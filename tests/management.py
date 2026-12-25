"""A03, A04, A06, A08, A10 and A12. Manage live EAP policy over mutual TLS."""
import argparse
from contextlib import closing, contextmanager
import ipaddress
import json
import os
from pathlib import Path
import secrets
import select
import socket
import sqlite3
import ssl
import subprocess
import tempfile
import time

import diagnostics
import m1
import m1_lab as lab
import m2
import m3
import radsec


PORT = 19443
HYBRID = ssl.OPENSSL_VERSION_INFO >= (3, 5)
SEARCH = "/v1/audit/search"
GET = "/v1/policy/get"
SET = "/v1/policy/set"
ROLLBACK = "/v1/policy/rollback"


def fixtures(root):
    lab.fixtures(root)
    # The two CAs in the standard lab have the same subject for rotation tests.
    # Give the operator trust domain its own subject as well as its own key.
    def openssl(*args):
        subprocess.run(["openssl", *args], cwd=root, check=True, capture_output=True, timeout=10)

    def ca(path, *key):
        openssl("req", "-new", "-x509", *key, "-days", "3",
                "-subj", "/CN=Radix Operator CA", "-out", path,
                "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
                "-addext", "keyUsage=critical,keyCertSign,cRLSign")

    previous = (root / "other.pem").read_bytes()
    ca("other.pem", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
       "-nodes", "-keyout", "other.key")
    (root / "bundle.pem").write_bytes(previous + (root / "other.pem").read_bytes())
    # Same device CA key under another subject and path.
    ca("shared.pem", "-key", "ca.key")
    openssl("req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
            "-nodes", "-subj", "/CN=operator", "-keyout", "operator.key", "-out", "operator.csr")
    openssl("x509", "-req", "-in", "operator.csr", "-CA", "other.pem", "-CAkey", "other.key",
            "-days", "2", "-set_serial", "11", "-extfile", "client.ext", "-out", "operator.pem")


class Management:
    def __init__(self, binary, root, ips, *, resolve=None):
        self.binary, self.root, self.ips = binary, root, ips
        self.resolve = resolve
        self.driver = binary.parent / "examples/packet_driver" if m1.PIPE else binary
        self.config = root / "management.toml"
        self.log = root / "management.log"
        self.path = root / "test.db"
        self.unknown = secrets.token_bytes(32)
        self.private = [lab.KEY, b"PRIVATE KEY", m3.DEVICE.encode(), m2.SESSION,
                        m2.FIRST.encode(), m2.ROTATED.encode(), m2.PREFIX.encode(),
                        m2.V4_HOST.encode(), b"anonymous"]
        self.private.extend(key.hex().encode() for key in
                            (m3.ADMIN, m3.ADMIN[:-1], m3.VIEWER, m3.DISABLED, self.unknown))

    def configure(self, mode, ca="other.pem"):
        self.mode = mode
        bind = [f"[{ip}]:{PORT}" if ip == lab.V6 else f"{ip}:{PORT}" for ip in self.ips]
        self.config.write_text((self.root / "radix.toml").read_text() + f"""
[management]
bind = {json.dumps(bind)}
ca_file = "{ca}"
cert_file = "server.pem"
key_file = "server.key"
post_quantum = "{mode}"
""")

    def command(self, ip):
        args = [self.binary, "--config", self.config]
        if m1.PIPE:
            args[0] = self.binary.parent / "examples/management_driver"
            args += ["--family", "6" if ip == lab.V6 else "4"]
        return args

    def invalid_startup(self):
        for mode, ca, reason in (("invalid", "other.pem", b"invalid management settings"),
                                 ("preferred", "shared.pem", b"management_requires_separate_ca"),
                                 ("preferred", "bundle.pem", b"tls_single_ca_required")):
            self.configure(mode, ca)
            result = subprocess.run(self.command(self.ips[0]), input=b"", capture_output=True,
                                    env=dict(os.environ, RADIX_TEST_SECRET=lab.KEY.decode()), timeout=5)
            assert result.returncode == 1 and b'"ready"' not in result.stderr, (mode, ca)
            assert reason in result.stderr, (mode, ca)
            assert all(value not in result.stderr for value in self.private)

    @contextmanager
    def process(self, ip=None, denied=False):
        stream = subprocess.PIPE if m1.PIPE else None
        env = dict(os.environ, RADIX_TEST_SECRET=lab.KEY.decode())
        with self.log.open("wb") as log, subprocess.Popen(
                self.command(ip), env=env, stdin=stream, stdout=stream, stderr=log, bufsize=0) as proc:
            try:
                deadline = time.monotonic() + 8
                while b'"ready"' not in self.log.read_bytes():
                    if proc.poll() is not None or time.monotonic() > deadline:
                        raise RuntimeError("Management service failed to become ready")
                    time.sleep(0.01)
                yield proc
                if m1.PIPE:
                    proc.stdin.close()
                else:
                    proc.terminate()
                assert proc.wait(timeout=5) == int(denied)
                logs = self.log.read_bytes()
                assert all(value not in logs for value in self.private)
            finally:
                if proc.poll() is None:
                    proc.kill()

    @contextmanager
    def service(self, mode="preferred"):
        self.configure(mode)
        if m1.PIPE:
            with lab.server(self.driver, self.root, self.ips, fragment_size=300) as db:
                yield db
        else:
            with self.process(), closing(sqlite3.connect(self.path)) as db:
                db.execute("PRAGMA foreign_keys=ON")
                yield db
                assert not db.execute("PRAGMA foreign_key_check").fetchall()

    @contextmanager
    def connection(self, ip, denied):
        if self.resolve is not None:
            ip = self.resolve("radix.test")
        if m1.PIPE:
            with self.process(ip, denied) as proc:
                def read():
                    if not select.select([proc.stdout], [], [], 5)[0]:
                        raise TimeoutError("Management driver stalled")
                    return os.read(proc.stdout.fileno(), 65536)

                yield proc.stdin.write, read
        else:
            with socket.create_connection((ip, PORT), timeout=5) as sock:
                yield sock.sendall, lambda: sock.recv(65536)

    def post(self, ip, path, data, *, token=m3.ADMIN, expected=200, cert="operator",
             groups=m1.CLASSICAL, extra=b"", media="application/json", **tls):
        body = data if isinstance(data, bytes) else json.dumps(data).encode()
        wire = (f"POST {path} HTTP/1.1\r\nHost: radix.test\r\nAuthorization: Bearer {token.hex()}\r\n"
                f"Content-Type: {media}\r\nContent-Length: {len(body)}\r\n").encode()
        wire += extra + b"\r\n" + body
        offset = 0 if m1.PIPE else self.log.stat().st_size
        with self.connection(ip, expected is None) as stream:
            if groups == m1.HYBRID and not hasattr(ssl.SSLContext, "set_groups"):
                assert expected is None
                radsec.hybrid_only_denial(self.root, stream)
                return
            peer = radsec.Nas(self.root, stream, cert=cert, groups=groups, **tls)
            try:
                peer.run(peer.tls.do_handshake)
                # Fragment both headers and JSON across TLS records.
                parts = (wire,) if expected != 200 else (wire[:10], wire[10:-3], wire[-3:])
                for part in parts:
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
            assert status.split()[:2] == [b"HTTP/1.1", str(expected).encode()], status
            headers = dict(line.lower().split(b": ", 1) for line in lines)
            assert headers[b"cache-control"] == b"no-store" and headers[b"connection"] == b"close"
            size = int(headers[b"content-length"])
            assert len(body) <= size <= 65536
            body += peer.exact(size - len(body))
            assert all(value not in raw + body for value in self.private)
            if expected == 200:
                assert headers[b"content-type"] == b"application/json"
            else:
                assert not body
        events = [json.loads(line) for line in self.log.read_bytes()[offset:].splitlines()
                  if line.startswith(b"{")]
        [event] = [e for e in events if e["event"] == "management"]
        assert event["family"] == ipaddress.ip_address(ip).version and event["mode"] == self.mode
        assert event["status"] == expected
        assert event["tls_version"] == ("TLS1.2" if tls.get("tls12") else "TLS1.3")
        if tls.get("tls12"):
            assert event["tls_group"] == "secp256r1"
        elif groups == m1.BOTH and self.mode != "disabled":
            assert event["tls_group"] == m1.HYBRID
        elif groups == m1.CLASSICAL:
            assert event["tls_group"] == "X25519"
        else:
            assert event["tls_group"] in ("X25519", "secp256r1", "secp384r1")
        if body:
            result = json.loads(body)
            if path == SEARCH:
                assert isinstance(result, list)
                assert all(type(row[k]) is bool for row in result for k in ("closed", "revoked"))
            return result


def snapshot(db):
    return {table: db.execute(f"SELECT * FROM {table} ORDER BY rowid").fetchall() for table in (
        "device_policies", "policy_history", "audit_logs", "devices", "certificate_revocations")}


def fail_then_retry(post, db, route, data, vlan, version):
    before = snapshot(db)
    key = dict(device=data["device"])
    original = post(GET, key, token=m3.VIEWER)
    assert original["policy_version"] == data["expected_version"]
    with db:
        db.execute("""CREATE TRIGGER fail_policy_audit BEFORE INSERT ON audit_logs
                      BEGIN SELECT RAISE(ABORT,'injected'); END""")
    try:
        post(route, data, expected=503)
        assert post(GET, key) == original
        assert snapshot(db) == before
    finally:
        with db:
            db.execute("DROP TRIGGER fail_policy_audit")
    assert post(route, data) == dict(vlan=vlan, policy_version=version)
    assert post(GET, key, token=m3.VIEWER) == dict(vlan=vlan, policy_version=version)
    action = "policy_set" if route == SET else "policy_rolled_back"
    assert db.execute("""SELECT actor,target_id,action FROM audit_logs
                         ORDER BY id DESC LIMIT 1""").fetchone() == ("owner", m3.DEVICE, action)
    assert m1.count(db, "audit_logs") == len(before["audit_logs"]) + 1
    committed = snapshot(db)
    post(route, data, expected=409)
    assert snapshot(db) == committed


def policy_without_history(test, db, ip):
    key = dict(device=m3.DEVICE)
    before = snapshot(db)
    version = db.execute("PRAGMA data_version").fetchone()
    assert not m1.count(db, "grants")
    for token in (m3.ADMIN, m3.VIEWER):
        assert test.post(ip, GET, key, token=token) == dict(vlan=10, policy_version=1)
        assert test.post(ip, GET, dict(device="b"), token=token) == dict(vlan=20, policy_version=2)
        test.post(ip, GET, dict(device="missing"), token=token, expected=409)
    for token in (test.unknown, m3.DISABLED):
        for query in (key, dict(device="missing")):
            test.post(ip, GET, query, token=token, expected=403)
    for cert in (None, "a"):
        test.post(ip, GET, key, cert=cert, expected=None)
    for invalid in ({}, [m3.DEVICE], dict(device=""), dict(device="b\n"),
                    dict(key, vlan=30), b'{"device":"b","device":"b"}'):
        test.post(ip, GET, invalid, expected=400)
    # The pipe driver boots a new server and refreshes NAS configuration for
    # each request. A persistent HTTPS server must make no database commits.
    if not m1.PIPE:
        assert db.execute("PRAGMA data_version").fetchone() == version
    assert snapshot(db) == before


def exercise(binary, root, ips, *, resolve=None):
    fixtures(root)
    c_hybrid = m1.build_peer(root)
    test = Management(binary, root, ips, resolve=resolve)
    with lab.server(test.driver, root, ips, fragment_size=300) as db:
        m3.enroll(root, db)
        # Simulate a device upgraded without a recoverable version 1.
        with db:
            db.execute("UPDATE device_policies SET policy_version=2 WHERE device_id='b'")

    ip = ips[0]

    def post(route, data, **options):
        return test.post(ip, route, data, **options)

    family = 6 if ip == lab.V6 else 4
    query = dict(address=m2.FIRST, limit=10)
    change = dict(device=m3.DEVICE, expected_version=1, vlan=20)
    restore = dict(device=m3.DEVICE, expected_version=2, restore_version=1)
    with test.service() as db, m2.accounting(ip) as send:
        policy_without_history(test, db, ip)
        grant = m1.authenticate(root, db, ip, "TLS1.3")
        test.private.append(grant)
        initial = diagnostics.event(db, grant, "lab", family, 10, "TLS1.3")
        assert test.post(ip, SEARCH, query) == []
        m2.acknowledge(send, m2.request(m2.START, grant, addresses=(m2.FIRST, m2.V4_HOST)))
        m2.acknowledge(send, m2.request(m2.INTERIM, grant, addresses=(m2.ROTATED,)))
        before = snapshot(db)
        for cert in (None, "a"):
            test.post(ip, SET, change, cert=cert, expected=None)
        test.post(ip, SET, change, name="wrong.test", expected=None)
        for token in (test.unknown, m3.DISABLED):
            test.post(ip, SEARCH, query, token=token, expected=403)
        for token in (test.unknown, m3.DISABLED, m3.VIEWER):
            test.post(ip, SET, change, token=token, expected=403)
        for address in (m2.FIRST, m2.ROTATED, m2.PREFIX, m2.V4_HOST):
            assert test.post(ip, SEARCH, dict(query, address=address), token=m3.VIEWER) == [initial]
        for media in ("application/json", "application/pkcs10"):
            test.post(ip, "/v1/enroll", change, media=media, expected=400)
        test.post(ip, SET, change, extra=b"Content-Length: 0\r\n", expected=400)
        test.post(ip, SET, b"{", expected=400)
        test.post(ip, SET, [m3.DEVICE, 1, 20], expected=400)
        test.post(ip, SET, change, token=m3.ADMIN[:-1], expected=400)
        test.post(ip, SET, dict(change, vlan=4095), expected=400)
        test.post(ip, SET, dict(change, role="admin"), expected=400)
        test.post(ip, SEARCH, dict(query, limit=0), expected=400)
        test.post(ip, SEARCH, dict(query, address="2001:db8::1/64"), expected=400)
        assert snapshot(db) == before
        # Commit after protected EAP success but before the final ACK. The
        # pending grant must not authorize the previous VLAN.
        m1.authenticate(root, db, ip, "TLS1.3", expected="reject_policy_changed",
                        before_ack=lambda: fail_then_retry(post, db, SET, change, 20, 2))
        second = m1.authenticate(root, db, ip, "TLS1.3", expected_vlan=20,
                                 groups=m1.BOTH if c_hybrid else m1.CLASSICAL)
        test.private.append(second)
        current = diagnostics.event(db, second, "lab", family, 20, "TLS1.3")
        current.update(policy_version=2, tls_group=m1.HYBRID if c_hybrid else "X25519")
        m2.acknowledge(send, m2.request(m2.START, second, addresses=(m2.FIRST,)))
        initial["closed"] = True
        history = [current, initial]
        assert test.post(ip, SEARCH, query) == history
        assert test.post(ip, SEARCH, dict(query, limit=1)) == [current]

    ip = ips[-1]
    with test.service() as db:
        before = snapshot(db)
        # Simulate conflicting direct provisioning of an existing revision.
        # Neither readers nor writers may proceed until the original is restored.
        with db:
            db.execute("UPDATE device_policies SET vlan_id=40 WHERE device_id=?", (m3.DEVICE,))
        try:
            test.post(ip, GET, dict(device=m3.DEVICE), token=m3.VIEWER, expected=409)
            test.post(ip, ROLLBACK, restore, expected=409)
        finally:
            with db:
                db.execute("UPDATE device_policies SET vlan_id=20 WHERE device_id=?", (m3.DEVICE,))
        assert snapshot(db) == before
        test.post(ip, ROLLBACK, restore, token=m3.VIEWER, expected=403)
        test.post(ip, ROLLBACK, dict(restore, restore_version=2), expected=400)
        test.post(ip, ROLLBACK, dict(restore, device="b"), expected=409)
        assert snapshot(db) == before
        fail_then_retry(post, db, ROLLBACK, restore, 10, 3)
        # Historical decisions still show version 2. A live read sees the rollback.
        assert test.post(ip, SEARCH, query) == history
        assert test.post(ip, GET, dict(device=m3.DEVICE)) == dict(vlan=10, policy_version=3)
        assert db.execute("""SELECT policy_version,vlan_id FROM policy_history
                             WHERE device_id=? ORDER BY policy_version""", (m3.DEVICE,)).fetchall() == [
            (1, 10), (2, 20), (3, 10)]
        m1.authenticate(root, db, ip, "TLS1.3", expected_vlan=10)
        m3.revoke(binary, test.path, expected=2)
        initial["revoked"] = current["revoked"] = True
        revoked = snapshot(db)
        test.post(ip, GET, dict(device=m3.DEVICE), token=m3.VIEWER, expected=409)
        assert test.post(ip, GET, dict(device="b")) == dict(vlan=20, policy_version=2)
        test.post(ip, SET, dict(change, expected_version=3), expected=409)
        test.post(ip, ROLLBACK, dict(restore, expected_version=3), expected=409)
        assert snapshot(db) == revoked

    test.invalid_startup()
    for mode in ("required", "disabled", "preferred"):
        with test.service(mode) as db:
            for address in ips:
                if mode == "required":
                    test.post(address, SEARCH, query, expected=None)
                    test.post(address, SEARCH, query, tls12=True, expected=None)
                else:
                    assert test.post(address, SEARCH, query) == history
                    assert test.post(address, SEARCH, query, tls12=True) == history
                if HYBRID:
                    assert test.post(address, SEARCH, query, groups=m1.BOTH) == history
                    assert test.post(address, GET, dict(device="b"), groups=m1.BOTH) == dict(
                        vlan=20, policy_version=2)
                if mode == "disabled" and (c_hybrid or HYBRID and hasattr(ssl.SSLContext, "set_groups")):
                    test.post(address, SEARCH, query, groups=m1.HYBRID, expected=None)
                if mode == "preferred":
                    m1.authenticate(root, db, address, "TLS1.3", expected="reject_revoked")
                    m1.authenticate(root, db, address, "TLS1.3", cert="b", expected_vlan=20)
            assert snapshot(db) == revoked
    print("Current policy lookup without grants and after rollback passed", ips)
    print("Management search, role checks, policy retry, rollback and revocation passed", ips)


def audit_search_paging(binary, root, ips):
    """CLI --offset and HTTPS /v1/audit/search offset paging with optional exact NAS scope."""
    fixtures(root)
    m1.build_peer(root)
    test = Management(binary, root, ips)
    with lab.server(test.driver, root, ips, fragment_size=300) as db:
        m3.enroll(root, db)
    ip = ips[0]
    family = 6 if ip == lab.V6 else 4
    expected_all, expected_b = [], []
    with closing(sqlite3.connect(test.path)) as db, db:
        db.execute("INSERT INTO nas_devices(id, enabled) VALUES ('branch-b', 1)")
        cert_id = db.execute(
            "SELECT id FROM certificates WHERE device_id=? LIMIT 1", (m3.DEVICE,)
        ).fetchone()[0]
        for idx in range(1, 108):
            nas = "lab" if idx % 2 == 1 else "branch-b"
            vlan = 110 if nas == "lab" else 210
            trace_id = db.execute(
                """INSERT INTO auth_traces(nas_id,family,identifier,decision,eap,framed_count,
                       tls_version,tls_group,mode,transport)
                   VALUES (?,?,77,'accept',1,0,'TLS1.3','X25519','preferred','udp')""",
                (nas, family),
            ).lastrowid
            grant = f"grant-page-{idx}"
            db.execute(
                """INSERT INTO grants(id,nas_id,cert_id,trace_id,policy_version,vlan_id,issued_at)
                   VALUES (?,?,?,?,1,?,unixepoch())""",
                (grant, nas, cert_id, str(trace_id), vlan),
            )
            db.execute(
                "INSERT INTO session_addresses VALUES (?,4,?,32,'acct',100,100,NULL)",
                (grant, ipaddress.IPv4Address(m2.V4_HOST).packed),
            )
            db.execute(
                "INSERT INTO session_addresses VALUES (?,6,?,128,'acct',100,100,NULL)",
                (grant, ipaddress.IPv6Address(m2.FIRST).packed),
            )
            expected_all.append(trace_id)
            if nas == "branch-b":
                expected_b.append(trace_id)
    expected_all.reverse()
    expected_b.reverse()

    with test.service() as db:
        before = snapshot(db)
        for address in (m2.V4_HOST, m2.FIRST):
            p1 = test.post(ip, SEARCH, dict(address=address, limit=100, offset=0), token=m3.VIEWER)
            p2 = test.post(ip, SEARCH, dict(address=address, limit=100, offset=100), token=m3.VIEWER)
            empty = test.post(ip, SEARCH, dict(address=address, limit=10, offset=107), token=m3.VIEWER)
            assert [r["trace_id"] for r in p1 + p2] == expected_all
            assert empty == []
            assert test.post(ip, SEARCH, dict(address=address, limit=100), token=m3.ADMIN) == p1

            sb1 = test.post(ip, SEARCH, dict(address=address, limit=30, nas_id="branch-b", offset=0), token=m3.VIEWER)
            sb2 = test.post(ip, SEARCH, dict(address=address, limit=30, nas_id="branch-b", offset=30), token=m3.VIEWER)
            assert len(sb1) == 30 and len(sb2) == len(expected_b) - 30
            assert [r["trace_id"] for r in sb1 + sb2] == expected_b
            assert all(r["nas_id"] == "branch-b" and r["vlan"] == 210 for r in sb1 + sb2)

            # Invalid offsets fail with HTTP 400 and roles stay enforced.
            for bad in (-1, 1000001, "10", 1.5):
                test.post(ip, SEARCH, dict(address=address, limit=10, offset=bad), expected=400)
            test.post(ip, SEARCH, b'{"address":"::1","limit":10,"offset":0,"offset":1}', expected=400)
            test.post(ip, SEARCH, dict(address=address, limit=10, offset=100), token=test.unknown, expected=403)
            test.post(ip, SEARCH, dict(address=address, limit=10, offset=100), token=m3.DISABLED, expected=403)

            cli_p2 = subprocess.run(
                [binary, "audit-search", "--database", test.path, "--address", address,
                 "--limit", "100", "--offset", "100"],
                input=m3.VIEWER.hex().encode() + b"\n", capture_output=True, timeout=5)
            assert cli_p2.returncode == 0, cli_p2.stderr
            assert json.loads(cli_p2.stdout) == p2

            cli_sb2 = subprocess.run(
                [binary, "audit-search", "--database", test.path, "--address", address,
                 "--offset", "30", "--limit", "30", "--nas", "branch-b"],
                input=m3.ADMIN.hex().encode() + b"\n", capture_output=True, timeout=5)
            assert cli_sb2.returncode == 0, cli_sb2.stderr
            assert json.loads(cli_sb2.stdout) == sb2

            for bad_args in (
                ["--offset", "-1"],
                ["--offset", "1000001"],
                ["--offset", "abc"],
                ["--offset", "0", "--offset", "1"],
            ):
                bad_cli = subprocess.run(
                    [binary, "audit-search", "--database", test.path, "--address", address,
                     "--limit", "10", *bad_args],
                    input=m3.VIEWER.hex().encode() + b"\n", capture_output=True, timeout=5)
                assert bad_cli.returncode == 2, (bad_args, bad_cli.returncode, bad_cli.stderr)
        assert snapshot(db) == before
    print("Audit search offset paging across CLI and HTTPS passed", ips)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--require-hybrid", action="store_true")
    args = parser.parse_args()
    if not __debug__:
        raise SystemExit("Assertions required")
    print("Test transport:", "TLS and EAP pipes (no socket evidence)" if m1.PIPE
          else "HTTPS and UDP loopback")
    print("Management TLS library:", ssl.OPENSSL_VERSION)
    if not HYBRID:
        if args.require_hybrid:
            raise SystemExit("Python with OpenSSL 3.5+ required for hybrid offers")
        print("GAP: Python OpenSSL lacks hybrid support. Hybrid offers skipped.")
    for stack in m1.STACKS:
        with tempfile.TemporaryDirectory() as directory:
            exercise(args.binary.resolve(), Path(directory), stack)
        with tempfile.TemporaryDirectory() as directory:
            audit_search_paging(args.binary.resolve(), Path(directory), stack)
