"""A03, A08–A10 and A12. Independent OpenSSL NAS carrying EAP and accounting."""
import argparse
from contextlib import closing, contextmanager, nullcontext
import hashlib
import hmac
import json
import os
from pathlib import Path
import select
import signal
import socket
import sqlite3
import ssl
import subprocess
import tempfile
import time
from unittest.mock import patch

import m1
import m1_lab as lab
import m2

PORT = 18208
NAS_SECRET = lab.KEY


def write_config(root, ips, mode, mixed):
    hosts = [f"[{ip}]" if ":" in ip else ip for ip in ips]
    # Pin the wrong-CA peer too, so pinning alone cannot pass that negative case.
    def pin(name):
        der = ssl.PEM_cert_to_DER_cert((root / f"{name}.pem").read_text())
        return hashlib.sha256(der).hexdigest()

    def udp(port):
        return json.dumps([f"{host}:{port}" for host in hosts] if mixed else [])

    config = root / "radix.toml"
    config.write_text(f"""database = "test.db"
auth_bind = {udp(lab.PORT)}
acct_bind = {udp(lab.PORT + 1)}
[[nas]]
id = "lab"
enabled = true
endpoints = {json.dumps(ips if mixed else [])}
secret_env = "RADIX_TEST_SECRET"
radsec_fingerprint = "{pin('a')}"
[[nas]]
id = "wrong-ca"
enabled = true
endpoints = []
secret_env = "RADIX_TEST_SECRET"
radsec_fingerprint = "{pin('untrusted')}"
[radsec]
bind = {json.dumps([f"{host}:{PORT}" for host in hosts])}
ca_file = "ca.pem"
cert_file = "server.pem"
key_file = "server.key"
post_quantum = "{mode}"
[eap_tls]
ca_file = "ca.pem"
cert_file = "server.pem"
key_file = "server.key"
fragment_size = 300
post_quantum = "preferred"
""")
    return config


@contextmanager
def service(binary, root, ips, mode, family=None, denied=False, mixed=False, *, expect_kill=False):
    config = write_config(root, ips, mode, mixed)
    args = [binary, "--config", config]
    if family:
        args.extend(["--family", str(family)])
    stream = subprocess.PIPE if family else None
    log = root / "service.log"
    env = dict(os.environ, RADIX_TEST_SECRET=NAS_SECRET.decode())
    with log.open("wb") as out, subprocess.Popen(
            args, env=env, stdin=stream, stdout=stream, stderr=out, bufsize=0) as proc:
        try:
            deadline = time.monotonic() + 8
            while b'"ready"' not in log.read_bytes():
                if proc.poll() is not None or time.monotonic() > deadline:
                    raise RuntimeError("RadSec lab server failed to become ready")
                time.sleep(0.02)
            yield proc
            if expect_kill:
                assert not family and proc.poll() == -signal.SIGKILL
            elif family:
                proc.stdin.close()
                assert proc.wait(timeout=5) == int(denied)
            else:
                assert proc.poll() is None
                proc.terminate()
                assert proc.wait(timeout=5) == 0
            logs = log.read_bytes()
            assert (b'"stopped"' in logs) == (not expect_kill)
            assert all(token not in logs for token in (NAS_SECRET, m2.SESSION, b"PRIVATE KEY"))
        finally:
            if proc.poll() is None:
                proc.kill()


@contextmanager
def connection(binary, root, ips, mode, ip, denied=False):
    if m1.PIPE:
        with service(binary, root, ips, mode, 6 if ip == lab.V6 else 4, denied) as proc:
            def write(data):
                assert proc.stdin.write(data) == len(data)

            def read():
                if not select.select([proc.stdout], [], [], 5)[0]:
                    raise TimeoutError("RadSec driver stalled")
                return os.read(proc.stdout.fileno(), 65536)

            yield write, read
    else:
        with socket.create_connection((ip, PORT), timeout=5) as sock:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            yield sock.sendall, lambda: sock.recv(65536)


class Nas:
    """Drive the same TLS records over either TCP or the stream driver."""

    def __init__(self, root, stream, *, cert="a", trust="ca", name="radix.test",
                 groups=m1.CLASSICAL, tls12=False):
        self.write, self.read = stream
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        version = ssl.TLSVersion.TLSv1_2 if tls12 else ssl.TLSVersion.TLSv1_3
        ctx.minimum_version = ctx.maximum_version = version
        ctx.load_verify_locations(root / f"{trust}.pem")
        if cert:
            ctx.load_cert_chain(root / f"{cert}.pem", root / f"{cert}.key")
        if groups == m1.CLASSICAL:
            ctx.set_ecdh_curve("prime256v1" if tls12 else "X25519")
        elif hasattr(ctx, "set_groups"):
            ctx.set_groups(groups)
        else:
            # Older Python on OpenSSL 3.5+ uses the provider's default offer.
            assert groups == m1.BOTH
        self.incoming, self.outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
        self.tls = ctx.wrap_bio(self.incoming, self.outgoing, server_hostname=name)

    def run(self, operation, *args):
        while True:
            try:
                result = operation(*args)
            except ssl.SSLWantReadError:
                if self.outgoing.pending:
                    self.write(self.outgoing.read())
                data = self.read()
                if not data:
                    raise EOFError("RadSec stream closed")
                self.incoming.write(data)
            else:
                if self.outgoing.pending:
                    self.write(self.outgoing.read())
                return result

    def exact(self, size):
        data = bytearray()
        while len(data) < size:
            chunk = self.run(self.tls.read, size - len(data))
            if not chunk:
                raise EOFError("RadSec peer closed the session")
            data.extend(chunk)
        return bytes(data)

    def send(self, packet):
        # Split even the RADIUS header across TLS records.
        assert self.run(self.tls.write, packet[:2]) == 2
        assert self.run(self.tls.write, packet[2:]) == len(packet) - 2
        return self.reply()

    def reply(self):
        header = self.exact(4)
        size = int.from_bytes(header[2:], "big")
        assert 20 <= size <= 4096
        return header + self.exact(size - 4)

    def close(self):
        # Send close_notify before EOF. The server may end the stream immediately.
        try:
            self.tls.unwrap()
        except ssl.SSLWantReadError:
            pass
        if self.outgoing.pending:
            self.write(self.outgoing.read())


def deny(root, stream, db, *, malformed=False, **options):
    before = m1.count(db, "auth_traces")
    nas = Nas(root, stream, **options)
    verify_server = "trust" in options or "name" in options
    try:
        nas.run(nas.tls.do_handshake)
        # A TLS 1.3 client may finish locally before it sees a server alert.
        nas.send(b"\x04\x01\x00\x13" if malformed else m2.request(m2.START))
    except ssl.SSLCertVerificationError:
        assert verify_server
    except (ConnectionError, EOFError, ssl.SSLError):
        assert not verify_server
    else:
        raise AssertionError("Unexpected RADIUS reply to denied peer or invalid frame")
    assert m1.count(db, "auth_traces") == before
    m2.owners(db)


def session(root, stream, db, ip, mode, groups, tls12=False):
    before, = db.execute("SELECT coalesce(max(id),0) FROM auth_traces").fetchone()
    nas = Nas(root, stream, groups=groups, tls12=tls12)
    nas.run(nas.tls.do_handshake)
    assert nas.tls.version() == ("TLSv1.2" if tls12 else "TLSv1.3")
    # The pinned NAS cannot use its own certificate for network admission.
    m1.authenticate(root, db, ip, "TLS1.3", cert="a", expected="reject_unregistered",
                    send_fn=nas.send)
    grant = m1.authenticate(root, db, ip, "TLS1.3", cert="b", send_fn=nas.send)
    addresses = (m2.FIRST, m2.V4_HOST)
    start = m2.request(m2.START, grant, addresses=addresses)
    # Coalesce a duplicate Start in the same record and consume both responses.
    m2.acknowledge(lambda packet: nas.send(packet + packet), start)
    m2.acknowledge(lambda _: nas.reply(), start)
    m2.owners(db, ("lab", grant))
    m2.addresses(db, grant, *addresses)
    m2.acknowledge(nas.send, m2.request(m2.STOP, grant))
    m2.owners(db)
    m2.addresses(db, grant, *addresses, expired=True)
    nas.close()
    traces = db.execute("""SELECT DISTINCT family,transport,transport_tls_version,
                           transport_tls_group,transport_mode FROM auth_traces
                           WHERE id > ?""", (before,)).fetchall()
    [(family, transport, version, group, policy)] = traces
    assert (family, transport, version, policy) == (
        6 if ip == lab.V6 else 4, "radsec", "TLS1.2" if tls12 else "TLS1.3", mode)
    if groups == m1.CLASSICAL:
        assert group == ("secp256r1" if tls12 else "X25519"), group
    elif mode == "disabled":
        assert group in ("X25519", "secp256r1", "secp384r1"), group
    else:
        assert group == m1.HYBRID, group
    # The public wire value must never key the stored session identifier.
    token = hmac.digest(NAS_SECRET, b"radix/session/v1\0lab\0" + m2.SESSION, "sha256")
    assert db.execute("""SELECT acct_status,session_token FROM auth_traces WHERE id > ?
                         AND acct_status IS NOT NULL ORDER BY id""", (before,)).fetchall() == [
        (m2.START, token), (m2.STOP, token)]


def hybrid_only_denial(root, stream):
    # Older Python versions cannot restrict SSLContext to a hybrid group.
    # The independent C peer emits a normal TLS ClientHello before EAP framing.
    with m1.peer(root, "TLS1.3", m1.HYBRID, "a") as peer:
        hello = peer.exchange(b"")
    write, read = stream
    write(hello)
    record = bytearray()
    while len(record) < 7:
        chunk = read()
        assert chunk, "Expected a fatal TLS alert"
        record.extend(chunk)
    # No common group. The server must fail before sending a ServerHello.
    assert record[0] == 21 and record[3:7] == bytes([0, 2, 2, 40]), record[:7]


def exercise(binary, root, ips, mode, hybrid, c_hybrid):
    # TCP reuses the listener after errors. The stream driver owns one connection.
    server = nullcontext() if m1.PIPE else service(binary, root, ips, mode)
    with server, closing(sqlite3.connect(root / "test.db")) as db:
        db.execute("PRAGMA foreign_keys=ON")
        failures, offers = [], []
        if hybrid:
            offers.append({"groups": m1.BOTH})
        if mode == "required":
            failures = [{}, {"tls12": True}]
        else:
            offers.append({"groups": m1.CLASSICAL})
        if mode == "preferred":
            offers.append({"groups": m1.CLASSICAL, "tls12": True})
            failures = [
                {"cert": None}, {"cert": "b"}, {"cert": "untrusted"},
                {"trust": "other"}, {"name": "wrong.test"}, {"malformed": True}]
        elif mode == "disabled" and hybrid and hasattr(ssl.SSLContext, "set_groups"):
            failures = [{"groups": m1.HYBRID}]
        for ip in ips:
            if mode == "disabled" and c_hybrid and not hasattr(ssl.SSLContext, "set_groups"):
                before = m1.count(db, "auth_traces")
                with connection(binary, root, ips, mode, ip, denied=True) as stream:
                    hybrid_only_denial(root, stream)
                assert m1.count(db, "auth_traces") == before
                print("Hybrid-only ClientHello denied in disabled mode", ip)
            for case in failures + offers:
                denied = case in failures
                with connection(binary, root, ips, mode, ip, denied=denied) as stream:
                    if not db.execute("SELECT 1 FROM users").fetchone():
                        lab.enroll(root, db, name="b")
                    with patch.object(lab, "KEY", b"radsec"):
                        if denied:
                            deny(root, stream, db, **case)
                        else:
                            session(root, stream, db, ip, mode, **case)
        assert db.execute("PRAGMA foreign_key_check").fetchall() == []


def bind_conflict(binary, root, ips):
    # The preceding RadSec-only runs committed registrations without UDP sources.
    def snapshot(db):
        return (db.execute("SELECT id,enabled FROM nas_devices ORDER BY id").fetchall(),
                db.execute("SELECT * FROM nas_endpoints ORDER BY rowid").fetchall())

    config = write_config(root, ips, "preferred", mixed=True)
    with closing(sqlite3.connect(root / "test.db")) as db:
        before = snapshot(db)
        assert before == ([("lab", 1), ("wrong-ca", 1)], [])
        # Block only the last listener, after the server binds UDP and IPv4 TCP.
        with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as busy:
            busy.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            busy.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            busy.bind((lab.V6, PORT))
            busy.listen(1)
            failed = subprocess.run([binary, "--config", config], capture_output=True,
                                    env=dict(os.environ, RADIX_TEST_SECRET=NAS_SECRET.decode()),
                                    timeout=5)
        assert failed.returncode == 1 and b'"ready"' not in failed.stderr
        events = [json.loads(line) for line in failed.stderr.splitlines() if line.startswith(b"{")]
        [failure] = [event for event in events if event["event"] == "bind_failed"]
        assert failure["listener"] == f"[{lab.V6}]:{PORT}" and "in use" in failure["error"]
        assert snapshot(db) == before


def mixed_transports(binary, root):
    """One NAS may switch accounting transports, but cannot move in-flight EAP."""
    ips = [lab.V4, lab.V6]
    bind_conflict(binary, root, ips)
    with service(binary, root, ips, "preferred", mixed=True), \
            closing(sqlite3.connect(root / "test.db")) as db, \
            connection(binary, root, ips, "preferred", lab.V4) as stream4, \
            connection(binary, root, ips, "preferred", lab.V6) as stream6, \
            m1.transport(lab.V4) as udp, m2.accounting(lab.V4) as acct:
        assert db.execute("""SELECT family FROM nas_endpoints WHERE nas_id='lab'
                             AND transport='udp' AND enabled=1 ORDER BY family""").fetchall() == [
            (4,), (6,)]
        print("RadSec bind conflict, NAS snapshot rollback and restart passed")
        nas4, nas6 = Nas(root, stream4), Nas(root, stream6)
        nas4.run(nas4.tls.do_handshake)
        nas6.run(nas6.tls.do_handshake)
        with m1.peer(root, "TLS1.3", m1.CLASSICAL, "b") as tls:
            start = m1.request(1, b"\x01anonymous", None, b"anonymous")
            _, attrs, eap = m1.verify(start, udp(start))
            payload = m1.Fragments(tls).respond(eap)
            with patch.object(lab, "KEY", b"radsec"):
                other = m1.request(eap[1], payload, attrs[24][0], b"anonymous")
                # First vary only the transport, then change address family too.
                for family, nas in [(4, nas4), (6, nas6)]:
                    assert m1.verify(other, nas.send(other))[0] == 3
                    last = db.execute("""SELECT family,transport,decision FROM auth_traces
                                         ORDER BY id DESC LIMIT 1""").fetchone()
                    assert last == (family, "radsec", "reject_state")
            own = m1.request(eap[1], payload, attrs[24][0], b"anonymous")
            assert m1.verify(own, udp(own))[0] == 11

        grant = m1.authenticate(root, db, lab.V4, "TLS1.3", cert="b")
        m2.acknowledge(acct, m2.request(m2.START, grant))
        with patch.object(lab, "KEY", b"radsec"):
            m2.acknowledge(nas6.send, m2.request(m2.INTERIM, grant, addresses=(m2.ROTATED,)))
            m2.owners(db, ("lab", grant))
            m2.addresses(db, grant, m2.ROTATED)
            m2.acknowledge(nas6.send, m2.request(m2.STOP, grant))
            m2.owners(db)
        nas4.close()
        nas6.close()
    print("Mixed UDP and RadSec State isolation and accounting continuity passed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--require-hybrid", action="store_true")
    args = parser.parse_args()
    if not __debug__:
        raise SystemExit("Assertions required")
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        binary = args.binary.resolve()
        print("Test transport:", "TLS pipes (no TCP evidence)" if m1.PIPE else "TCP loopback")
        c_hybrid = m1.build_peer(root)
        lab.fixtures(root)
        print("RadSec TLS library:", ssl.OPENSSL_VERSION)
        hybrid = ssl.OPENSSL_VERSION_INFO >= (3, 5)
        if not hybrid:
            if args.require_hybrid:
                raise SystemExit("Python with OpenSSL 3.5+ required for hybrid offers")
            print("GAP: Python OpenSSL lacks hybrid support. Hybrid offers skipped.")
        elif not c_hybrid and not hasattr(ssl.SSLContext, "set_groups"):
            if args.require_hybrid:
                raise SystemExit("No peer can send a hybrid-only offer")
            print("GAP: No hybrid-only offer available against disabled mode.")
        for ips in m1.STACKS:
            for mode in ("preferred", "required", "disabled"):
                exercise(binary, root, ips, mode, hybrid, c_hybrid)
        if not m1.PIPE:
            mixed_transports(binary, root)
        print("RadSec client pinning, server verification, EAP and accounting passed")
