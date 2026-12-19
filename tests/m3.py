"""A04, A06, A11 and A13. Revoke one device locally while two sessions share addresses."""
import argparse
from contextlib import closing, nullcontext
import hashlib
import json
from pathlib import Path
import secrets
import shutil
import sqlite3
import ssl
import subprocess
import tempfile
from unittest.mock import patch

import m1
import m1_lab as lab
import m2
import radsec


DEVICE = "private-device-a"
ADMIN = secrets.token_bytes(32)
VIEWER = secrets.token_bytes(32)
DISABLED = secrets.token_bytes(32)


def enroll(root, db):
    lab.enroll(root, db, name="b", vlan=20)
    # A has two overlapping credentials. Both devices belong to the same user.
    shutil.copyfile(root / "a.key", root / "renewed.key")
    subprocess.run(["openssl", "req", "-new", "-key", "renewed.key", "-subj", "/CN=renewed",
                    "-out", "renewed.csr"], cwd=root, capture_output=True, check=True, timeout=10)
    subprocess.run(["openssl", "x509", "-req", "-in", "renewed.csr", "-CA", "ca.pem",
                    "-CAkey", "ca.key", "-days", "2", "-set_serial", "5", "-extfile",
                    "client.ext", "-out", "renewed.pem"], cwd=root, capture_output=True,
                   check=True, timeout=10)
    with db:
        db.execute("INSERT INTO devices VALUES (?,'b','active')", (DEVICE,))
        db.execute("INSERT INTO device_policies VALUES (?,10,1)", (DEVICE,))
        for name, serial in (("a", lab.SERIAL_A), ("renewed", 5)):
            der = ssl.PEM_cert_to_DER_cert((root / f"{name}.pem").read_text())
            db.execute("""INSERT INTO certificates
                          SELECT ?,issuer_id,?,user_id,?,not_before,not_after
                          FROM certificates WHERE id='b'""", (name, bytes([serial]), DEVICE))
            db.execute("INSERT INTO certificate_fingerprints VALUES (?,?)",
                       (name, hashlib.sha256(der).digest()))
        for actor, key, role, enabled in (("owner", ADMIN, "admin", 1),
                                          ("reader", VIEWER, "viewer", 1),
                                          ("former", DISABLED, "admin", 0)):
            db.execute("INSERT INTO local_operators(id,token_hash,role,enabled) VALUES (?,?,?,?)",
                       (actor, hashlib.sha256(key).digest(), role, enabled))


def revoke(cli, path, token=ADMIN, *, device=DEVICE, reason="lost", expected=None):
    command = [cli, "revoke-device", "--database", path, "--device", device, "--reason", reason]
    result = subprocess.run(command, input=token.hex().encode() + b"\n", capture_output=True,
                            timeout=5)
    assert token[:32].hex().encode() not in result.stdout + result.stderr
    assert device.encode() not in result.stderr
    if expected is None:
        assert result.returncode != 0 and not result.stdout
        return result.returncode, result.stderr
    assert result.returncode == 0
    report = json.loads(result.stdout)
    assert report["changed"] is bool(expected)
    assert report["revoked_certificates"] == expected
    assert report["enforcement"] == "unknown"


def snapshot(db):
    return [db.execute(f"SELECT * FROM {table} ORDER BY rowid").fetchall()
            for table in ("devices", "certificate_revocations", "audit_logs",
                          "revocation_outbox", "online_sessions", "accounting_bindings")]


def check_revocation(cli, path, db):
    before = snapshot(db)
    denied = (1, b"revocation failed: permission denied\n")
    for token in (VIEWER, DISABLED, secrets.token_bytes(32)):
        for device in (DEVICE, "unknown-device"):
            assert revoke(cli, path, token, device=device) == denied
    assert b"device not found" in revoke(cli, path, device="unknown-device")[1]
    assert b"invalid operator token" in revoke(cli, path, ADMIN + b"extra")[1]
    for reason in ("", "unrecognized", "lost\n"):
        assert revoke(cli, path, reason=reason)[0] == 2
    assert snapshot(db) == before

    # A persistent trigger affects the independent CLI connection. Fail only
    # after one certificate and its outbox entry have been written.
    with db:
        db.execute("""CREATE TRIGGER fail_second BEFORE INSERT ON revocation_outbox
                      WHEN (SELECT count(*) FROM revocation_outbox)=1
                      BEGIN SELECT RAISE(ABORT,'synthetic failure'); END""")
    try:
        assert b"cannot commit revocation" in revoke(cli, path)[1]
        assert snapshot(db) == before
    finally:
        with db:
            db.execute("DROP TRIGGER fail_second")
    revoke(cli, path, expected=2)
    assert dict(db.execute("SELECT id,status FROM devices")) == {DEVICE: "disabled", "b": "active"}
    assert db.execute("""SELECT cert_id,actor,reason FROM certificate_revocations
                         JOIN revocation_outbox USING(cert_id) ORDER BY cert_id""").fetchall() == [
        ("a", "owner", "lost"), ("renewed", "owner", "lost")]
    assert db.execute("""SELECT action,target_id,actor,reason FROM audit_logs
                         ORDER BY action,target_id""").fetchall() == [
        ("certificate_revoked", "a", "owner", "lost"),
        ("certificate_revoked", "renewed", "owner", "lost"),
        ("device_disabled", DEVICE, "owner", "lost")]
    committed = snapshot(db)
    revoke(cli, path, reason="retired", expected=0)
    assert snapshot(db) == committed
    return committed


def exercise(binary, cli, root):
    missing = root / "missing.db"
    revoke(cli, missing)
    assert not missing.exists()
    config = dict(ips=[lab.V4, lab.V6], separate_nas=True, fragment_size=300)
    shared = (m2.FIRST, m2.V4_HOST)
    with lab.server(binary, root, **config, crash=True) as db, m1.transport(lab.V4) as send:
        enroll(root, db)
        m1.authenticate(root, db, lab.V4, "TLS1.3", cert="renewed")
        last = None

        def remember(packet):
            nonlocal last
            last = packet
            return send(packet)

        first = m1.authenticate(root, db, lab.V4, "TLS1.3", send_fn=remember)
        second = m1.authenticate(root, db, lab.V6, "TLS1.3", cert="b", expected_vlan=20)
        for ip, grant in ((lab.V4, first), (lab.V6, second)):
            with m2.accounting(ip) as acct:
                m2.acknowledge(acct, m2.request(m2.START, grant, addresses=shared))
        both = (("lab", first), ("other", second))
        m2.owners(db, *both)
        assert m1.verify(last, send(last))[0] == 2
        committed = check_revocation(cli, root / "test.db", db)
        m2.owners(db, *both)
        stale = send(last)
        assert stale is None or m1.verify(last, stale)[0] == 3
        m1.authenticate(root, db, lab.V4, "TLS1.3", expected="reject_revoked")
    print("Role checks, rollback, idempotent retry and stale acceptance suppression passed")

    with lab.server(binary, root, **config) as db, m2.accounting(lab.V4) as acct:
        assert snapshot(db) == committed
        for ip in (lab.V4, lab.V6):
            for cert in ("a", "renewed"):
                m1.authenticate(root, db, ip, "TLS1.3", cert=cert, expected="reject_revoked")
            m1.authenticate(root, db, ip, "TLS1.3", cert="b", expected_vlan=20)
        m2.acknowledge(acct, m2.request(m2.STOP, second))
        m2.owners(db, *both)
        m2.acknowledge(acct, m2.request(m2.STOP, first))
        m2.owners(db, ("other", second))
        m2.addresses(db, first, *shared, expired=True)
        m2.addresses(db, second, *shared)
    print("Crash recovery, restart denial, sibling device reauthentication and exact Stop passed")
    print("Live enforcement and endpoint connectivity remain unknown")


def rotate(binary, cli, root):
    # Same CA name, same leaf serial, distinct signing keys and owners.
    ca, other = [(root / f"{name}.pem").read_bytes() for name in ("ca", "other")]
    (root / "overlap.pem").write_bytes(other + ca)
    (root / "duplicate.pem").write_bytes(ca + ca)
    opts = dict(ips=[lab.V4, lab.V6], fragment_size=300)
    with lab.server(binary, root, **opts) as db:
        lab.enroll(root, db)
        lab.enroll(root, db, name="b", vlan=20)
        with db:
            db.execute("INSERT INTO local_operators VALUES ('owner',?,'admin',1)",
                       (hashlib.sha256(ADMIN).digest(),))
            issuer = hashlib.sha256(ssl.PEM_cert_to_DER_cert(other.decode())).hexdigest()
            leaf = ssl.PEM_cert_to_DER_cert((root / "untrusted.pem").read_text())
            db.execute("""INSERT INTO certificates SELECT 'untrusted',?,serial,'b','b',
                          not_before,not_after FROM certificates WHERE id='a'""", (issuer,))
            db.execute("INSERT INTO certificate_fingerprints VALUES ('untrusted',?)",
                       (hashlib.sha256(leaf).digest(),))
        m1.authenticate(root, db, lab.V6, "TLS1.3", cert="untrusted", expected="reject_untrusted")

    try:
        with lab.server(binary, root, **opts, ca_file="duplicate.pem"):
            raise AssertionError("Duplicate issuer key must prevent startup")
    except RuntimeError:
        assert b"tls_duplicate_ca_key" in (root / "service.log").read_bytes()

    with lab.server(binary, root, **opts, ca_file="overlap.pem") as db:
        for ip in opts["ips"]:
            m1.authenticate(root, db, ip, "TLS1.3")
            m1.authenticate(root, db, ip, "TLS1.3", cert="untrusted", expected_vlan=20)
        # Revoke after protected success but before the client sends the final ACK.
        m1.authenticate(root, db, lab.V6, "TLS1.3", expected="reject_revoked",
                        before_ack=lambda: revoke(cli, root / "test.db", device="a", expected=1))
    with lab.server(binary, root, **opts, ca_file="other.pem") as db:
        for ip in opts["ips"]:
            m1.authenticate(root, db, ip, "TLS1.3", cert="b", expected="reject_untrusted")
            m1.authenticate(root, db, ip, "TLS1.3", cert="untrusted", expected_vlan=20)
    with lab.server(binary, root, **opts, ca_file="overlap.pem", crash=True) as db:
        m1.authenticate(root, db, lab.V4, "TLS1.3", expected="reject_revoked")
        m1.authenticate(root, db, lab.V4, "TLS1.3", cert="b", expected_vlan=20)
        m1.authenticate(root, db, lab.V6, "TLS1.3", cert="untrusted", expected_vlan=20)
        # End this process without another authentication after the CLI commit.
        revoke(cli, root / "test.db", device="b", expected=2)
    with lab.server(binary, root, **opts, ca_file="overlap.pem") as db:
        for name in ("a", "b", "untrusted"):
            m1.authenticate(root, db, lab.V6, "TLS1.3", cert=name, expected="reject_revoked")
    print("Equal serials, issuer retirement, trust rollback and final ACK revocation passed")


def reused_radsec(binary, cli, root):
    # A is the NAS in this independent lab. B is the only enrolled endpoint.
    ips = [lab.V6]
    server = nullcontext() if m1.PIPE else radsec.service(binary, root, ips, "preferred")
    path = root / "test.db"
    with server, radsec.connection(binary, root, ips, "preferred", lab.V6) as stream, \
            closing(sqlite3.connect(path)) as db, patch.object(lab, "KEY", b"radsec"):
        db.execute("PRAGMA foreign_keys=ON")
        lab.enroll(root, db, name="b")
        with db:
            db.execute("INSERT INTO local_operators VALUES ('owner',?,'admin',1)",
                       (hashlib.sha256(ADMIN).digest(),))
        nas = radsec.Nas(root, stream)
        nas.run(nas.tls.do_handshake)
        last = None

        def remember(packet):
            nonlocal last
            last = packet
            return nas.send(packet)

        grant = m1.authenticate(root, db, lab.V6, "TLS1.3", cert="b", send_fn=remember)
        m2.acknowledge(nas.send, m2.request(m2.START, grant))
        revoke(cli, path, device="b", reason="compromised", expected=1)
        m2.owners(db, ("lab", grant))
        # A cached success must be suppressed even on the existing stream.
        # Send an Interim in the same flight so a silent drop is observable.
        m2.acknowledge(lambda packet: nas.send(last + packet), m2.request(m2.INTERIM, grant))
        m1.authenticate(root, db, lab.V6, "TLS1.3", cert="b",
                        expected="reject_revoked", send_fn=nas.send)
        m2.owners(db, ("lab", grant))
        m2.acknowledge(nas.send, m2.request(m2.STOP, grant))
        m2.owners(db)
        nas.close()
    print("Revocation and accounting on the same IPv6 RadSec stream passed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--cli", type=Path)
    args = parser.parse_args()
    if not __debug__:
        raise SystemExit("Assertions required")
    if m1.PIPE and not args.cli:
        parser.error("Pipe tests require --cli pointing to the server binary")
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        binary = args.binary.resolve()
        cli = (args.cli or binary).resolve()
        print("Test transport:", "handler and TLS pipes (no socket evidence)" if m1.PIPE
              else "UDP and RadSec TCP loopback")
        for name, run in [("udp", exercise), ("radsec", reused_radsec), ("rotation", rotate)]:
            lab_root = root / name
            lab_root.mkdir()
            m1.build_peer(lab_root)
            lab.fixtures(lab_root)
            driver = binary.with_name("radsec_driver") if m1.PIPE and name == "radsec" else binary
            run(driver, cli, lab_root)
