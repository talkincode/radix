"""A01, A07, A08, A12 and A13. Drive HTTPS enrollment, renewal and EAP-TLS."""
import argparse
from contextlib import closing, contextmanager
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import select
import shutil
import socket
import sqlite3
import ssl
import subprocess
import tempfile
import time

import m1
import m1_lab as lab
import m3
import radsec


PORT = 18443
HYBRID = ssl.OPENSSL_VERSION_INFO >= (3, 5)


def csr(root, name):
    # None of the requested identity or extensions may become trusted policy.
    return subprocess.run([
        "openssl", "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
        "-nodes", "-sha256", "-keyout", f"{name}.key", "-outform", "DER",
        "-subj", "/CN=untrusted-input", "-addext", "basicConstraints=critical,CA:TRUE",
        "-addext", "subjectAltName=DNS:untrusted-input", "-addext", "extendedKeyUsage=serverAuth",
    ], cwd=root, check=True, capture_output=True, timeout=10).stdout


def install(root, name, der, issuer):
    cert = hashlib.sha256(der).hexdigest()
    leaf = root / f"{cert}.pem"
    # Make the mTLS client's chain explicit during same-subject issuer rotation.
    leaf.write_text(ssl.DER_cert_to_PEM_cert(der) + (root / f"{issuer}.pem").read_text())
    shutil.copyfile(root / f"{name}.key", root / f"{cert}.key")
    subprocess.run(["openssl", "verify", "-x509_strict", "-purpose", "sslclient", "-CAfile",
                    root / f"{issuer}.pem", leaf], check=True, capture_output=True, timeout=5)
    text = subprocess.check_output(["openssl", "x509", "-in", leaf, "-noout", "-text"], timeout=5)
    assert b"CA:FALSE" in text and b"TLS Web Client Authentication" in text
    assert b"untrusted-input" not in text and b"TLS Web Server Authentication" not in text
    return cert


def provision(root, db):
    lab.enroll(root, db, name="b", vlan=20)
    with db:
        db.execute("INSERT INTO users VALUES ('alice','test-alice','active')")
        db.execute("INSERT INTO devices VALUES (?,'alice','active')", (m3.DEVICE,))
        db.execute("INSERT INTO device_policies VALUES (?,10,1)", (m3.DEVICE,))
        for actor, key, role in (("owner", m3.ADMIN, "admin"), ("reader", m3.VIEWER, "viewer")):
            db.execute("INSERT INTO local_operators VALUES (?,?,?,1)",
                       (actor, hashlib.sha256(key).digest(), role))


def snapshot(db):
    return [db.execute(f"SELECT * FROM {table} ORDER BY rowid").fetchall() for table in (
        "enrollment_invitations", "certificate_issuances", "certificates",
        "certificate_fingerprints", "audit_logs")]


class Lab:
    def __init__(self, binary, root, ips, *, resolve=None):
        self.binary, self.root, self.ips = binary, root, ips
        self.resolve = resolve
        self.config = root / "enrollment.toml"
        self.log = root / "https.log"
        self.path = root / "test.db"
        self.private = [lab.KEY, m3.DEVICE.encode(), m3.ADMIN.hex().encode(), b"PRIVATE KEY"]

    def invite(self, request, *, operator=m3.ADMIN, ttl=600, expected=0):
        cmd = [self.binary, "invite-device", "--database", self.path, "--device", m3.DEVICE,
               "--csr-sha256", hashlib.sha256(request).hexdigest(), "--ttl-secs", str(ttl)]
        result = subprocess.run(cmd, input=operator.hex().encode() + b"\n",
                                capture_output=True, timeout=5)
        assert result.returncode == expected
        assert operator.hex().encode() not in result.stdout + result.stderr
        if expected:
            assert not result.stdout
            return
        token = result.stdout.removesuffix(b"\n")
        assert len(token) == 64 and bytes.fromhex(token.decode()).hex().encode() == token
        assert token not in result.stderr
        self.private.append(token)
        return token

    def invalid_startup(self):
        original = self.config.read_text()
        args = [self.binary, "--config", self.config]
        if m1.PIPE:
            args[0] = self.binary.parent / "examples/enrollment_driver"
            args += ["--family", "6" if self.ips[0] == lab.V6 else "4"]
        for setting, replacement in (("ca.key", "other.key"),
                                     ('ca_file = "ca.pem"', 'ca_file = "other.pem"'),
                                     ("preferred", "invalid")):
            assert setting in original
            self.config.write_text(original.replace(setting, replacement))
            failed = subprocess.run(args, input=b"", capture_output=True, timeout=5,
                                    env=dict(os.environ, RADIX_TEST_SECRET=lab.KEY.decode()))
            assert failed.returncode == 1 and b'"ready"' not in failed.stderr
            assert all(value not in failed.stderr for value in self.private)

    @contextmanager
    def process(self, family=None, denied=False):
        args = [self.binary, "--config", self.config]
        if family:
            args[0] = self.binary.parent / "examples/enrollment_driver"
            args += ["--family", str(family)]
        stream = subprocess.PIPE if family else None
        env = dict(os.environ, RADIX_TEST_SECRET=lab.KEY.decode())
        with self.log.open("wb") as log, subprocess.Popen(
                args, env=env, stdin=stream, stdout=stream, stderr=log, bufsize=0) as proc:
            try:
                deadline = time.monotonic() + 8
                while b'"ready"' not in self.log.read_bytes():
                    if proc.poll() is not None or time.monotonic() > deadline:
                        raise RuntimeError("Enrollment service failed to become ready")
                    time.sleep(0.01)
                yield proc
                if family:
                    proc.stdin.close()
                    assert proc.wait(timeout=5) == int(denied)
                else:
                    proc.terminate()
                    assert proc.wait(timeout=5) == 0
                logs = self.log.read_bytes()
                assert all(value not in logs for value in self.private)
            finally:
                if proc.poll() is None:
                    proc.kill()

    @contextmanager
    def service(self, mode="preferred", issuer="ca"):
        self.mode = mode
        trust = "overlap.pem" if issuer == "other" else "ca.pem"

        def endpoints(port):
            return json.dumps([f"[{ip}]:{port}" if ":" in ip else f"{ip}:{port}" for ip in self.ips])

        self.config.write_text(f"""database = "test.db"
auth_bind = {endpoints(lab.PORT)}
acct_bind = {endpoints(lab.PORT + 1)}
[[nas]]
id = "lab"
enabled = true
endpoints = {json.dumps(self.ips)}
secret_env = "RADIX_TEST_SECRET"
[eap_tls]
ca_file = "{trust}"
cert_file = "server.pem"
key_file = "server.key"
fragment_size = 300
[enrollment]
bind = {endpoints(PORT)}
issuer_file = "{issuer}.pem"
issuer_key_file = "{issuer}.key"
cert_file = "server.pem"
key_file = "server.key"
post_quantum = "{mode}"
""")
        if m1.PIPE:
            driver = self.binary.parent / "examples/packet_driver"
            with lab.server(driver, self.root, self.ips, fragment_size=300, ca_file=trust) as db:
                yield db
        else:
            with self.process(), closing(sqlite3.connect(self.path)) as db:
                db.execute("PRAGMA foreign_keys=ON")
                yield db
                assert db.execute("PRAGMA foreign_key_check").fetchall() == []

    @contextmanager
    def connection(self, ip, denied):
        if self.resolve is not None:
            ip = self.resolve("radix.test")
        if m1.PIPE:
            with self.process(6 if ip == lab.V6 else 4, denied) as proc:
                def read():
                    if not select.select([proc.stdout], [], [], 5)[0]:
                        raise TimeoutError("Enrollment driver stalled")
                    return os.read(proc.stdout.fileno(), 65536)

                yield proc.stdin.write, read
        else:
            with socket.create_connection((ip, PORT), timeout=5) as sock:
                yield sock.sendall, lambda: sock.recv(65536)

    def post(self, ip, token, request, *, renew=False, cert=None, expected=200, extra=b"",
             groups=m1.CLASSICAL, **tls):
        route = b"/v1/renew" if renew else b"/v1/enroll"
        wire = (b"POST " + route + b" HTTP/1.1\r\nHost: radix.test\r\nAuthorization: Bearer "
                + token + b"\r\nContent-Type: application/pkcs10\r\nContent-Length: "
                + str(len(request)).encode() + b"\r\n" + extra + b"\r\n" + request)
        offset = 0 if m1.PIPE else self.log.stat().st_size
        with self.connection(ip, expected is None) as stream:
            if groups == m1.HYBRID and not hasattr(ssl.SSLContext, "set_groups"):
                assert expected is None
                radsec.hybrid_only_denial(self.root, stream)
                return
            peer = radsec.Nas(self.root, stream, cert=cert, groups=groups, **tls)
            try:
                peer.run(peer.tls.do_handshake)
                # Split both headers and body across records.
                for part in ((wire,) if extra else (wire[:10], wire[10:-20], wire[-20:])):
                    assert peer.run(peer.tls.write, part) == len(part)
                response = bytearray()
                while b"\r\n\r\n" not in response:
                    chunk = peer.run(peer.tls.read, 4096)
                    if not chunk:
                        raise EOFError("Missing HTTPS response")
                    response.extend(chunk)
                    assert len(response) <= 8192
            except ssl.SSLCertVerificationError:
                assert expected is None and "name" in tls
                return
            except (ConnectionError, EOFError, ssl.SSLError):
                assert expected is None and "name" not in tls
                return
            raw, body = bytes(response).split(b"\r\n\r\n", 1)
            status, *lines = raw.split(b"\r\n")
            assert int(status.split()[1]) == expected, status
            headers = dict(line.lower().split(b": ", 1) for line in lines)
            size = int(headers[b"content-length"])
            assert len(body) <= size < 8192
            body += peer.exact(size - len(body))
            assert token not in raw + body and headers[b"connection"] == b"close"
            assert headers[b"cache-control"] == b"no-store"
            if expected != 200:
                assert not body and headers.get(b"content-type") != b"application/pkix-cert"
                return
            assert headers[b"content-type"] == b"application/pkix-cert" and body
        events = [json.loads(line) for line in self.log.read_bytes()[offset:].splitlines()
                  if line.startswith(b"{")]
        [event] = [e for e in events if e["event"] == "enrollment" and e["status"] == 200]
        assert event["family"] == ipaddress.ip_address(ip).version and event["mode"] == self.mode
        assert event["tls_version"] == "TLS1.3"
        if groups == m1.BOTH and self.mode != "disabled":
            assert event["tls_group"] == m1.HYBRID
        else:
            assert event["tls_group"] in ("X25519", "secp256r1", "secp384r1")
        return body


def exercise(binary, root, ips, *, resolve=None):
    test = Lab(binary, root, ips, resolve=resolve)
    lab.fixtures(root)
    c_hybrid = m1.build_peer(root)
    (root / "overlap.pem").write_bytes((root / "ca.pem").read_bytes()
                                       + (root / "other.pem").read_bytes())
    ip = ips[0]
    first = csr(root, "first")
    second = csr(root, "second")
    with test.service() as db:
        provision(root, db)
        before = snapshot(db)
        test.invite(first, operator=m3.VIEWER, expected=1)
        test.invite(first, ttl=3601, expected=2)
        with db:
            db.execute("""CREATE TRIGGER fail_invite BEFORE INSERT ON enrollment_invitations
                          BEGIN SELECT RAISE(ABORT,'injected'); END""")
        test.invite(first, expected=1)
        assert snapshot(db) == before
        with db:
            db.execute("DROP TRIGGER fail_invite")
        expired = test.invite(first)
        with db:
            db.execute("""UPDATE enrollment_invitations SET created_at=unixepoch()-100,
                          expires_at=unixepoch()-1""")
        # Bind an invitation to a damaged CSR so only signature verification can deny it.
        damaged = first[:-1] + bytes([first[-1] ^ 1])
        bad = test.invite(damaged)
        token = test.invite(first)
        before = snapshot(db)
        test.post(ip, expired, first, expected=403)
        test.post(ip, bad, damaged, expected=403)
        test.post(ip, token, second, expected=403)
        test.post(ip, token, first, name="wrong.test", expected=None)
        test.post(ip, token, first, extra=b"Content-Length: 0\r\n", expected=400)
        with db:
            db.execute("UPDATE local_operators SET enabled=0 WHERE id='owner'")
        test.post(ip, token, first, expected=403)
        with db:
            db.execute("UPDATE local_operators SET enabled=1 WHERE id='owner'")
        assert snapshot(db) == before
        original = test.post(ip, token, first)
        old = install(root, "first", original, "ca")
        m1.authenticate(root, db, ip, "TLS1.3", cert=old)
        committed = snapshot(db)

    test.invalid_startup()
    # Retrying the same request after restart must return the original signed
    # leaf. Check every forced path independently from EAP's TLS policy.
    for mode in ("required", "disabled", "preferred"):
        with test.service(mode) as db:
            for address in ips:
                if mode == "required":
                    test.post(address, token, first, expected=None)
                    test.post(address, token, first, expected=None, tls12=True)
                else:
                    assert test.post(address, token, first) == original
                if HYBRID:
                    assert test.post(address, token, first, groups=m1.BOTH) == original
                force_hybrid = c_hybrid or HYBRID and hasattr(ssl.SSLContext, "set_groups")
                if mode == "disabled" and force_hybrid:
                    test.post(address, token, first, groups=m1.HYBRID, expected=None)
            assert snapshot(db) == committed

    issuer = "other" if len(ips) == 2 else "ca"
    ip = ips[-1]
    with test.service(issuer=issuer) as db:
        if issuer == "other":
            test.post(ip, token, first, expected=403)
        renewal = test.invite(second)
        before = snapshot(db)
        test.post(ip, renewal, second, expected=403)
        for other in (None, "b"):
            test.post(ip, renewal, second, renew=True, cert=other, expected=403)
        test.post(ip, renewal, first, renew=True, cert=old, expected=403)
        with db:
            db.execute("""CREATE TRIGGER fail_receipt BEFORE INSERT ON certificate_issuances
                          BEGIN SELECT RAISE(ABORT,'injected'); END""")
        test.post(ip, renewal, second, renew=True, cert=old, expected=503)
        assert snapshot(db) == before
        with db:
            db.execute("DROP TRIGGER fail_receipt")
        m1.authenticate(root, db, ip, "TLS1.3", cert=old)
        replacement = test.post(ip, renewal, second, renew=True, cert=old)
        new = install(root, "second", replacement, issuer)
        assert old != new
        m1.authenticate(root, db, ip, "TLS1.3", cert=new)
        assert db.execute("""SELECT c.id,c.user_id,c.device_id,i.prior_cert_id FROM certificates c
                             JOIN certificate_issuances i ON i.cert_id=c.id ORDER BY i.rowid""").fetchall() == [
            (old, "alice", m3.DEVICE, None), (new, "alice", m3.DEVICE, old)]
        committed = snapshot(db)

    with test.service(issuer=issuer) as db:
        for address in ips:
            assert test.post(address, renewal, second, renew=True, cert=old) == replacement
            test.post(address, renewal, second, renew=True, cert=new, expected=403)
        assert snapshot(db) == committed
        pending = csr(root, "pending")
        pending_token = test.invite(pending)
        m3.revoke(binary, test.path, expected=2)
        revoked = snapshot(db)
        test.post(ip, pending_token, pending, renew=True, cert=new, expected=403)
        test.post(ip, renewal, second, renew=True, cert=old, expected=403)
        test.invite(pending, expected=1)
        assert snapshot(db) == revoked
        for cert in (old, new):
            m1.authenticate(root, db, ip, "TLS1.3", cert=cert, expected="reject_revoked")
        m1.authenticate(root, db, ip, "TLS1.3", cert="b", expected_vlan=20)
    print("Enrollment, renewal, rollback, retry and revocation passed", ips,
          "replacement issuer" if issuer == "other" else "same issuer")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--require-hybrid", action="store_true")
    args = parser.parse_args()
    if not __debug__:
        raise SystemExit("Assertions required")
    print("Test transport:", "TLS and EAP pipes (no socket evidence)" if m1.PIPE
          else "HTTPS and UDP loopback")
    print("HTTPS TLS library:", ssl.OPENSSL_VERSION)
    if not HYBRID:
        if args.require_hybrid:
            raise SystemExit("Python with OpenSSL 3.5+ required for hybrid offers")
        print("GAP: Python OpenSSL lacks hybrid support. Hybrid offers skipped.")
    for stack in m1.STACKS:
        with tempfile.TemporaryDirectory() as directory:
            exercise(args.binary.resolve(), Path(directory), stack)
