"""M1 loopback acceptance using independent RADIUS framing and an OpenSSL peer."""
import argparse
from contextlib import contextmanager, nullcontext
import hashlib
import hmac
import ipaddress
import os
from pathlib import Path
import shlex
import shutil
import socket
import struct
import subprocess
import tempfile
import time

import m1_lab as lab
from m0 import attr, client

PIPE = os.getenv("RADIX_TEST_PIPE") == "1"
HYBRID = "X25519MLKEM768"
CLASSICAL = "X25519:P-256"
BOTH = f"{HYBRID}:{CLASSICAL}"
VERSIONS = ("TLS1.2", "TLS1.3")
STACKS = ([lab.V4], [lab.V6], [lab.V4, lab.V6])
LENGTH, MORE, START = 128, 64, 32


def build_peer(root):
    if shutil.which("pkg-config"):
        flags = subprocess.check_output(["pkg-config", "--cflags", "--libs", "openssl"], text=True)
    else:
        flags = "-lssl -lcrypto"
    peer = root / "peer"
    subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", Path(__file__).with_name("m1_peer.c"),
                    "-o", peer, *shlex.split(flags)], check=True)
    probe = subprocess.run([peer])
    assert probe.returncode in (0, 77)
    return probe.returncode == 0


class Peer:
    """The peer verifies the server and TLS 1.3 protected success before exporting."""

    def __init__(self, process):
        self.process = process
        self.msk = self.group = None

    def exchange(self, data):
        if data:
            self.process.stdin.write(struct.pack("!I", len(data)) + data)
            self.process.stdin.flush()
        size, = struct.unpack("!I", self.process.stdout.read(4))
        if size:
            flight = self.process.stdout.read(size)
            assert len(flight) == size
            return flight
        self.msk = self.process.stdout.read(64)
        self.group = self.process.stdout.readline().strip().decode()
        assert self.process.wait(timeout=3) == 0 and len(self.msk) == 64 and self.group
        return b""


@contextmanager
def peer(root, version, groups, cert):
    files = [f"{cert}.pem", f"{cert}.key"] if cert else ["-", "-"]
    with subprocess.Popen([root / "peer", version, groups, *files], cwd=root,
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE) as proc:
        try:
            yield Peer(proc)
        finally:
            proc.stdin.close()
            assert proc.wait(timeout=3) == 0


@contextmanager
def transport(ip, *, source=None):
    if PIPE:
        yield lambda data: lab.pipe_request(6 if ip == lab.V6 else 4, data)
        return
    with client(source or ip) as sock:
        sock.connect((ip, lab.PORT))
        sock.settimeout(1)

        def send(data):
            sock.send(data)
            try:
                return sock.recv(4096)
            except socket.timeout:
                return None

        yield send


def request(identifier, payload, state, outer):
    eap = struct.pack("!BBH", 2, identifier, len(payload) + 4) + payload
    attrs = attr(32, b"lab") + attr(1, outer)
    if state:
        attrs += attr(24, state)
    attrs += b"".join(attr(79, eap[i:i+253]) for i in range(0, len(eap), 253))
    attrs += attr(80, bytes(16))
    # Keep the RADIUS and EAP identifiers distinct even when the EAP ID wraps.
    packet = struct.pack("!BBH", 1, identifier ^ 128, 20 + len(attrs)) + os.urandom(16) + attrs
    return packet[:-16] + hmac.digest(lab.KEY, packet, "md5")


def verify(request_packet, reply):
    assert reply is not None, "No RADIUS response"
    code, identifier, length = struct.unpack("!BBH", reply[:4])
    assert identifier == request_packet[1] and length == len(reply)
    signed = reply[:4] + request_packet[4:20] + reply[20:]
    assert hashlib.md5(signed + lab.KEY).digest() == reply[4:20]
    attrs = {}
    pos = 20
    while pos < len(reply):
        kind, size = reply[pos:pos+2]
        assert size >= 2 and pos + size <= len(reply)
        if kind == 80:
            assert size == 18
            unsigned = signed[:pos+2] + bytes(16) + signed[pos+18:]
            assert hmac.digest(lab.KEY, unsigned, "md5") == reply[pos+2:pos+18]
        attrs.setdefault(kind, []).append(reply[pos+2:pos+size])
        pos += size
    assert len(attrs[80]) == 1
    eap = b"".join(attrs[79])
    assert len(eap) == int.from_bytes(eap[2:4], "big")
    if code == 11:
        assert eap[0] == 1 and eap[4] == 13 and len(attrs[24]) == 1 and attrs[24][0]
    else:
        assert code in (2, 3)
        assert eap == bytes([3 if code == 2 else 4, request_packet[1] ^ 128, 0, 4])
    if code != 2:
        assert not {25, 26, 64, 65, 81}.intersection(attrs)
    return code, attrs, eap


def verify_keys(values, authenticator, msk):
    """Check both RFC 2548 MPPE attributes against the peer's exported MSK."""
    salts = set()
    keys = {}
    for vsa in values:
        vendor, kind, length, salt = struct.unpack("!IBB2s", vsa[:8])
        assert vendor == 311 and length == len(vsa) - 4 and len(vsa) == 56
        assert salt[0] & 128 and salt not in salts
        salts.add(salt)
        previous = authenticator + salt
        clear = bytearray()
        for pos in range(8, len(vsa), 16):
            mask = hashlib.md5(lab.KEY + previous).digest()
            previous = vsa[pos:pos+16]
            clear.extend(x ^ y for x, y in zip(mask, previous))
        assert clear[0] == 32 and not any(clear[33:]) and kind not in keys
        keys[kind] = clear[1:33]
    assert len(keys) == 2 and hmac.compare_digest(keys[17] + keys[16], msk)


def count(db, table="grants"):
    return db.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]


def decision(db):
    return db.execute("SELECT decision FROM auth_traces ORDER BY id DESC LIMIT 1").fetchone()[0]


class Fragments:
    """Reassemble the server flight before passing it to the OpenSSL peer."""

    def __init__(self, tls):
        self.tls = tls
        self.incoming = bytearray()
        self.outgoing = b""
        self.total = None
        self.fragmented_in = self.fragmented_out = False

    def respond(self, eap):
        flags, data = eap[5], eap[6:]
        continuing = bool(self.outgoing)
        if continuing:
            assert flags == 0 and not data, "Expected a fragment acknowledgment"
        elif flags == START:
            assert not data and not self.incoming
            self.outgoing = self.tls.exchange(b"")
        else:
            assert not flags & ~(MORE | LENGTH)
            if flags & LENGTH:
                assert not self.incoming
                self.total, = struct.unpack("!I", data[:4])
                data = data[4:]
            self.incoming.extend(data)
            if flags & MORE:
                self.fragmented_in = True
                assert self.total and len(self.incoming) < self.total
                return bytes([13, 0])
            assert self.incoming and (self.total is None or len(self.incoming) == self.total)
            self.outgoing = self.tls.exchange(self.incoming)
            self.total = None
            self.incoming.clear()
        # Force both RADIUS attribute splitting and multiround EAP fragmentation.
        flags = 0
        header = b""
        if len(self.outgoing) > 300:
            flags = MORE
            self.fragmented_out = True
            if not continuing:
                flags |= LENGTH
                header = struct.pack("!I", len(self.outgoing))
        chunk, self.outgoing = self.outgoing[:300], self.outgoing[300:]
        return bytes([13, flags]) + header + chunk


def authenticate(root, db, ip, version, *, cert="a", outer=b"anonymous", groups=CLASSICAL,
                 expected="accept", mode="preferred", revoke=False, write_failure=False,
                 disable_before_ack=False, expected_vlan=10, change_before_ack=False,
                 invalidate_replay=False, send_fn=None, before_ack=None):
    before = count(db)
    channel = transport(ip) if send_fn is None else nullcontext(send_fn)
    with channel as send, peer(root, version, groups, cert) as tls:
        packet = request(254, b"\x01" + outer, None, outer)
        fragments = Fragments(tls)
        for _ in range(100):
            if tls.msk and before_ack is not None:
                before_ack()
                before_ack = None
            if tls.msk and disable_before_ack:
                with db:
                    db.execute("UPDATE users SET status='disabled' WHERE id='a'")
            if tls.msk and change_before_ack:
                with db:
                    db.execute("UPDATE device_policies SET vlan_id=20, policy_version=2 WHERE device_id='a'")
            if tls.msk and write_failure:
                with db:
                    db.execute("""CREATE TRIGGER inject_failure BEFORE INSERT ON grants
                                  BEGIN SELECT RAISE(ABORT,'injected'); END""")
                try:
                    assert send(packet) is None
                    assert count(db) == before and decision(db) != "accept"
                finally:
                    with db:
                        db.execute("DROP TRIGGER inject_failure")
                return
            reply = send(packet)
            code, attrs, eap = verify(packet, reply)
            if code in (2, 11):
                # Discard the first response as if lost. Retransmit every fragment,
                # including the final request, and require byte-for-byte replay.
                traces = count(db, "auth_traces")
                assert send(packet) == reply and count(db, "auth_traces") == traces
            if code != 11:
                break
            packet = request(eap[1], fragments.respond(eap), attrs[24][0], outer)
        else:
            raise AssertionError("Too many challenges")

        assert not write_failure
        actual = decision(db)
        if expected != "accept":
            assert code == 3 and count(db) == before, (version, cert, actual)
            assert actual == expected or (expected == "reject" and actual.startswith("reject_")), (
                version, cert, expected, actual)
            return
        assert code == 2 and actual == "accept", (ip, version, cert, actual)
        assert fragments.fragmented_in and fragments.fragmented_out and tls.msk
        verify_keys(attrs[26], packet[4:20], tls.msk)
        assert len(attrs[25]) == 1 and count(db) == before + 1
        row = db.execute("""SELECT g.cert_id, g.vlan_id, t.family, t.decision, t.tls_version,
                                   t.tls_group, t.mode FROM grants g JOIN auth_traces t
                            ON g.trace_id = CAST(t.id AS TEXT) WHERE g.id=?""",
                         (attrs[25][0].decode(),)).fetchone()
        group = tls.group.upper()
        assert attrs[64] == [struct.pack("!I", 13)]
        assert attrs[65] == [struct.pack("!I", 6)]
        assert attrs[81] == [bytes([0]) + str(expected_vlan).encode("ascii")]
        family = ipaddress.ip_address(ip).version
        assert row == (cert, expected_vlan, family, "accept", version, group, mode), row
        assert group == (HYBRID if HYBRID in groups and mode != "disabled" else "X25519")
        if invalidate_replay:
            with db:
                db.execute("UPDATE device_policies SET vlan_id=10, policy_version=3 WHERE device_id='a'")
            stale = send(packet)
            assert stale is None or verify(packet, stale)[0] == 3
            assert count(db) == before + 1
        if revoke:
            with db:
                db.execute("""INSERT INTO certificate_revocations
                              VALUES ('a','test','lab revoke',unixepoch())""")
            stale = send(packet)
            assert stale is None or verify(packet, stale)[0] == 3
            assert count(db) == before + 1
        return attrs[25][0]


def timeout_case(root, db, ip, version):
    before = count(db)
    with transport(ip) as send, peer(root, version, CLASSICAL, "a") as tls:
        start = request(1, b"\x01anonymous", None, b"anonymous")
        _, attrs, eap = verify(start, send(start))
        response = Fragments(tls).respond(eap)
        packet = request(eap[1], response, attrs[24][0], b"anonymous")
        time.sleep(1.1)
        stale = send(packet)
        assert stale is None or verify(packet, stale)[0] == 3
        assert count(db) == before


def state_case(root, db):
    # Both NAS registrations share the same lab secret to isolate State binding
    # from packet integrity. A rejected response must leave the owner able to retry.
    before = count(db)
    with transport(lab.V4) as owner, transport(lab.V6) as other, \
            peer(root, "TLS1.3", CLASSICAL, "a") as tls:
        start = request(1, b"\x01anonymous", None, b"anonymous")
        _, attrs, eap = verify(start, owner(start))
        state = attrs[24][0]
        response = Fragments(tls).respond(eap)
        valid = request(eap[1], response, state, b"anonymous")
        wrong = request(eap[1] ^ 1, response, state, b"anonymous")
        for send, packet in [(other, valid), (owner, wrong)]:
            assert verify(packet, send(packet))[0] == 3 and decision(db) == "reject_state"
        code, attrs, _ = verify(valid, owner(valid))
        assert code == 11 and attrs[24][0] != state
        consumed = request(eap[1], response, state, b"anonymous")
        assert verify(consumed, owner(consumed))[0] == 3 and decision(db) == "reject_state"
        assert count(db) == before


def capacity_case(db):
    # Bound abandoned exchanges per NAS. A second NAS retains its own budget.
    before = count(db)
    with transport(lab.V4) as full, transport(lab.V6) as other:
        for i in range(32):
            packet = request(i, b"\x01anonymous", None, b"anonymous")
            assert verify(packet, full(packet))[0] == 11
        packet = request(32, b"\x01anonymous", None, b"anonymous")
        assert verify(packet, full(packet))[0] == 3 and decision(db) == "reject_capacity"
        assert verify(packet, other(packet))[0] == 11
        time.sleep(1.1)
        fresh = request(33, b"\x01anonymous", None, b"anonymous")
        assert verify(fresh, full(fresh))[0] == 11
        assert count(db) == before


def exercise(binary, root, hybrid):
    # Use an independent client on each transport, including both paths of
    # dual stack. Pipe mode exercises the handler only, never socket behavior.
    for ips in STACKS:
        with lab.server(binary, root, ips, fragment_size=300) as db:
            if ips == [lab.V4]:
                lab.enroll(root, db)
            for ip in ips:
                for version in VERSIONS:
                    authenticate(root, db, ip, version)
                    authenticate(root, db, ip, version, cert="b", expected="reject_unregistered")
                if hybrid:
                    authenticate(root, db, ip, "TLS1.3", groups=BOTH)
                assert b"anonymous" not in (root / "service.log").read_bytes()
        print("A/B, MSK, grant and replay passed", ips)

    ip = lab.V4
    try:
        with lab.server(binary, root, [ip], mode="typo"):
            raise AssertionError("An invalid TLS policy must prevent readiness")
    except RuntimeError:
        assert b"invalid EAP-TLS settings" in (root / "service.log").read_bytes()

    with lab.server(binary, root, [ip, lab.V6], separate_nas=True) as db:
        state_case(root, db)
    with lab.server(binary, root, [ip, lab.V6], separate_nas=True, timeout_secs=1) as db:
        capacity_case(db)
    for mode in ("disabled", "required"):
        for ips in STACKS:
            with lab.server(binary, root, ips, mode=mode, fragment_size=300) as db:
                for address in ips:
                    for version in VERSIONS:
                        authenticate(root, db, address, version, mode=mode,
                                     expected="reject" if mode == "required" else "accept")
                    if hybrid:
                        authenticate(root, db, address, "TLS1.3", groups=BOTH, mode=mode)
                        authenticate(root, db, address, "TLS1.3", groups=HYBRID, mode=mode,
                                     expected="reject" if mode == "disabled" else "accept")
    print("Key exchange modes, configuration recovery and NAS State isolation passed")

    with lab.server(binary, root, [ip], fragment_size=300, timeout_secs=1) as db:
        for version in VERSIONS:
            timeout_case(root, db, ip, version)
            authenticate(root, db, ip, version)
    with lab.server(binary, root, [ip], fragment_size=300) as db:
        for version in VERSIONS:
            for cert, reason in (("mismatch", "mismatched"), ("untrusted", "untrusted"),
                                 ("expired", "expired"), ("server", "invalid_purpose"),
                                 (None, "missing_certificate")):
                authenticate(root, db, ip, version, cert=cert, expected="reject_" + reason)
            authenticate(root, db, ip, version, cert="b", outer=b"changed",
                         expected="reject_unregistered")
            with db:
                db.execute("UPDATE devices SET status='disabled' WHERE id='a'")
            authenticate(root, db, ip, version, expected="reject_disabled")
            with db:
                db.execute("UPDATE devices SET status='active' WHERE id='a'")
                db.execute("DELETE FROM device_policies")
            authenticate(root, db, ip, version, expected="reject_no_policy")
            with db:
                db.execute("INSERT INTO device_policies VALUES ('a',10,1)")
            authenticate(root, db, ip, version, disable_before_ack=True, expected="reject_disabled")
            with db:
                db.execute("UPDATE users SET status='active' WHERE id='a'")
            authenticate(root, db, ip, version, write_failure=True)
            authenticate(root, db, ip, version)
        authenticate(root, db, ip, "TLS1.3", revoke=True)
        authenticate(root, db, ip, "TLS1.3", expected="reject_revoked")
    with lab.server(binary, root, [ip]) as db:
        for version in VERSIONS:
            authenticate(root, db, ip, version, expected="reject_revoked")
        for version, group, mode, grants in db.execute("""
            SELECT tls_version, tls_group, mode, count(*) FROM auth_traces
            WHERE decision='accept' GROUP BY tls_version, tls_group, mode ORDER BY 1,2,3"""):
            print(f"Observed {version} {group} mode={mode}, grants={grants}")
    print("Certificate denials, timeout, storage recovery and revocation passed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--require-hybrid", action="store_true")
    args = parser.parse_args()
    if not __debug__:
        raise SystemExit("Assertions required")
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        print("Test transport:", "handler pipes (no UDP evidence)" if PIPE else "UDP loopback")
        hybrid = build_peer(root)
        if not hybrid:
            if args.require_hybrid:
                raise SystemExit("The OpenSSL peer does not support " + HYBRID)
            print("GAP: OpenSSL peer lacks hybrid support. Hybrid offers skipped.")
        lab.fixtures(root)
        exercise(args.binary.resolve(), root, hybrid)
