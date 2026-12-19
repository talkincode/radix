"""M5. Measure a native Linux server through enrollment and EAP-TLS authorization."""
import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import platform
import ssl
import subprocess
import sys
import tempfile
import time

import enrollment
import m1
import m1_lab as lab


EXTRA_EXCHANGES = 16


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
        assert self.server.poll() is None and values["VmHWM"] >= values["VmRSS"] > 0
        return values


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
            assert after["VmHWM"] >= idle["VmHWM"]
            results = dict(stack=ips, launch_to_ready_ms=test.ready_ms,
                           invitation_to_first_accept_ms=elapsed,
                           accepts=EXTRA_EXCHANGES + 1, idle_kib=idle, after_kib=after)
    if m1.PIPE:
        print("Synthetic enrollment and repeated authorization passed", ips)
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
        version = subprocess.check_output([args.binary, "--version"], text=True, timeout=5)
        print("Linux", platform.release(), platform.machine(), "CPUs", os.cpu_count(),
              version.strip(), ssl.OPENSSL_VERSION)
        print("UDP loopback, TLS1.3 X25519 EAP, sequential full exchanges with fragment retries")
    for stack in m1.STACKS:
        with tempfile.TemporaryDirectory() as directory:
            exercise(args.binary.resolve(), Path(directory), stack)
    print("NAS admission and endpoint connectivity remain unverified")
