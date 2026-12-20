"""M5. Measure a native Linux server through enrollment and EAP-TLS authorization."""
import argparse
from contextlib import ExitStack, contextmanager
import json
import os
from pathlib import Path
import platform
import ssl
import struct
import subprocess
import sys
import tempfile
import time

import enrollment
import m1
import m1_lab as lab


EXTRA_EXCHANGES = 16
OVERLAP = 8


class MeasuredLab(enrollment.Lab):
    @contextmanager
    def process(self, family=None, denied=False):
        started = time.monotonic()
        with super().process(family, denied) as proc:
            if not m1.PIPE:
                # The readiness event is polled by Lab at 10 ms intervals.
                self.ready_ms = round(1000 * (time.monotonic() - started), 2)
                self.server = proc
            yield proc

    def memory(self):
        # Sample only the long-running daemon, excluding the CLI and TLS peers.
        assert self.server.poll() is None
        assert self.server.args == [self.binary, "--config", self.config]
        proc = Path("/proc") / str(self.server.pid)
        assert (proc / "exe").samefile(self.binary)
        values = {}
        for line in (proc / "status").read_text().splitlines():
            if line.startswith(("VmRSS:", "VmHWM:")):
                name, size, unit = line.split()
                assert unit == "kB"
                values[name.rstrip(":")] = int(size)
        assert self.server.poll() is None
        return values


def memory_report(idle, after, held, completed):
    # Linux reports approximate RSS counters. Keep every raw sample, including
    # decreases between reads, and report the largest observed high-water mark.
    samples = dict(idle_kib=idle, after_kib=after, pending_ack_kib=held, completed_kib=completed)
    decreases = []
    previous = 0
    for phase, sample in samples.items():
        if not 0 < sample.get("VmRSS", 0) <= sample.get("VmHWM", 0):
            raise ValueError(f"Invalid daemon memory sample at {phase}: {sample}")
        if sample["VmHWM"] < previous:
            decreases.append(phase)
        previous = sample["VmHWM"]
    return dict(samples, max_observed_hwm_kib=max(s["VmHWM"] for s in samples.values()),
                hwm_decreases=decreases)


def check_memory_report():
    # Reproduce both cross-phase comparisons that used to abort the native lab.
    idle = dict(VmRSS=512, VmHWM=768)
    after = dict(VmRSS=512, VmHWM=640)
    held = dict(VmRSS=960, VmHWM=1024)
    completed = dict(VmRSS=768, VmHWM=896)
    report = memory_report(idle, after, held, completed)
    assert report["max_observed_hwm_kib"] == 1024
    assert report["hwm_decreases"] == ["after_kib", "completed_kib"]
    assert report["completed_kib"]["VmHWM"] == 896
    assert memory_report(idle, idle, completed, held)["hwm_decreases"] == []
    for bad in ({"VmRSS": 512}, {"VmHWM": 640}, dict(VmRSS=0, VmHWM=512),
                dict(VmRSS=768, VmHWM=512)):
        try:
            memory_report(idle, after, bad, completed)
        except ValueError:
            continue
        raise AssertionError("Invalid memory sample accepted")
    print("Memory regression checks passed. Decreases retained and invalid samples rejected.")


def first_accept(test, db, request):
    # Include local approval, HTTPS enrollment, client verification and installation.
    # Exclude key/CSR generation. Stop the timer on receipt of the first accept.
    ip = test.ips[0]
    started = time.monotonic()
    token = test.invite(request)
    der = test.post(ip, token, request)
    cert = enrollment.install(test.root, "initial", der, "ca")
    elapsed = None
    with m1.transport(ip) as send:
        def timed_send(packet):
            nonlocal elapsed
            reply = send(packet)
            if elapsed is None and reply and reply[0] == 2:
                elapsed = time.monotonic() - started
            return reply

        # Return metrics only after verifying the signature, VLAN, MSK and grant.
        m1.authenticate(test.root, db, ip, "TLS1.3", cert=cert, send_fn=timed_send)
    assert elapsed is not None
    return cert, round(1000 * elapsed, 2)


def overlapping_accepts(test, db, cert):
    # Advance one fragment per peer per round. This keeps independent sessions
    # live together without sharing a socket, racing trace reads or timing sleeps.
    before = m1.count(db)
    outer = b"anonymous"
    with ExitStack() as stack:
        active, waiting = [], {}
        for i in range(OVERLAP):
            ip = test.ips[i % len(test.ips)]
            send = stack.enter_context(m1.transport(ip))
            tls = stack.enter_context(m1.peer(test.root, "TLS1.3", m1.CLASSICAL, cert))
            packet = m1.request(254, b"\x01" + outer, None, outer)
            active.append((ip, send, m1.Fragments(tls), packet))
        for _ in range(100):
            next_round = []
            for ip, send, fragments, packet in active:
                code, attrs, eap = m1.verify(packet, send(packet))
                assert code == 11
                state, = attrs[24]
                packet = m1.request(eap[1], fragments.respond(eap), state, outer)
                if fragments.tls.msk:
                    assert fragments.fragmented_in and fragments.fragmented_out
                    assert state not in waiting and fragments.tls.group.upper() == "X25519"
                    waiting[state] = ip, send, fragments.tls.msk, packet
                else:
                    next_round.append((ip, send, fragments, packet))
            active = next_round
            if not active:
                break

        # Every peer verified protected success. Hold all final ACKs until
        # the daemon has been sampled with all eight exchanges outstanding.
        assert len(waiting) == OVERLAP and m1.count(db) == before
        held = None if m1.PIPE else test.memory()
        grants = set()
        for ip, send, msk, packet in waiting.values():
            reply = send(packet)
            code, attrs, _ = m1.verify(packet, reply)
            assert code == 2 and send(packet) == reply
            m1.verify_keys(attrs[26], packet[4:20], msk)
            assert attrs[64] == [struct.pack("!I", 13)] and attrs[65] == [struct.pack("!I", 6)]
            assert attrs[81] == [b"\x0010"]
            grant, = attrs[25]
            assert grant not in grants
            grants.add(grant)
            row = db.execute("""SELECT g.cert_id, g.vlan_id, t.family, t.decision, t.tls_version,
                                       t.tls_group FROM grants g JOIN auth_traces t
                                ON g.trace_id=CAST(t.id AS TEXT) WHERE g.id=?""",
                             (grant.decode(),)).fetchone()
            assert row == (cert, 10, 6 if ip == lab.V6 else 4, "accept", "TLS1.3", "X25519")
            assert m1.count(db) == before + len(grants)
        return held


def exercise(binary, root, ips):
    lab.fixtures(root)
    m1.build_peer(root)
    request = enrollment.csr(root, "initial")
    test = MeasuredLab(binary, root, ips)
    assert not test.path.exists()
    with test.service() as db:
        if not m1.PIPE:
            idle = test.memory()
        enrollment.provision(root, db)
        cert, elapsed = first_accept(test, db, request)
        for index in range(1, EXTRA_EXCHANGES + 1):
            m1.authenticate(root, db, ips[index % len(ips)], "TLS1.3", cert=cert)
        assert m1.count(db) == EXTRA_EXCHANGES + 1
        if not m1.PIPE:
            after = test.memory()
            results = dict(stack=ips, launch_to_ready_ms=test.ready_ms,
                           invitation_to_first_accept_ms=elapsed,
                           accepts=EXTRA_EXCHANGES + 1, overlap_accepts=OVERLAP)
        held = overlapping_accepts(test, db, cert)
        if not m1.PIPE:
            completed = test.memory()
            results.update(memory_report(idle, after, held, completed))
    if m1.PIPE:
        print("Synthetic enrollment and repeated authorization passed", ips)
        print("Overlapping EAP-TLS exchanges passed", OVERLAP, ips)
    else:
        print("M5 server measurements", json.dumps(results, sort_keys=True))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    args = parser.parse_args()
    if not __debug__:
        raise SystemExit("Assertions required")
    if m1.PIPE:
        print("Handler pipes only. No socket, timing or memory evidence.")
    elif sys.platform != "linux":
        raise SystemExit("Native measurements require Linux with procfs")
    else:
        check_memory_report()
        version = subprocess.check_output([args.binary, "--version"], text=True, timeout=5)
        print("Linux", platform.release(), platform.machine(), "CPUs", os.cpu_count(),
              version.strip(), ssl.OPENSSL_VERSION)
        print("UDP loopback, TLS1.3 X25519 EAP, serial retries then overlapping exchanges")
    for stack in m1.STACKS:
        with tempfile.TemporaryDirectory() as directory:
            exercise(args.binary.resolve(), Path(directory), stack)
    print("NAS admission and endpoint connectivity remain unverified")
