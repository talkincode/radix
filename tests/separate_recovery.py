"""A04, A07 and A08. Exercise management on a separate disposable Linux link."""
import argparse
from contextlib import closing
import hashlib
import os
from pathlib import Path
import secrets
import socket
import sqlite3
import sys

import enrollment
import m1
import m1_lab as lab
import m2
import m3
import management
from recovery_clients import ADMIN_SERVER, ENROLL_SERVER, ROOT, admin, enroll, signal, wait


def configure(service, family):
    def endpoint(address, port):
        return f"[{address}]:{port}" if family == 6 else f"{address}:{port}"

    # Keep RADIUS on the isolated server's loopback. Each HTTPS service has
    # its own veth address, with no default route on either client.
    radius = (ROOT / "radix.toml").read_text()
    service.config.write_text(radius + f"""
[enrollment]
bind = ["{endpoint(ENROLL_SERVER[family], enrollment.PORT)}"]
issuer_file = "ca.pem"
issuer_key_file = "ca.key"
cert_file = "server.pem"
key_file = "server.key"
post_quantum = "required"
[management]
bind = ["{endpoint(ADMIN_SERVER[family], management.PORT)}"]
ca_file = "other.pem"
cert_file = "server.pem"
key_file = "server.key"
post_quantum = "required"
""")


def check_clients(db, ip, cert, vlan):
    m1.authenticate(ROOT, db, ip, "TLS1.3", cert=cert, expected="reject_revoked")
    m1.authenticate(ROOT, db, ip, "TLS1.3", cert="a", expected="reject_unregistered")
    m1.authenticate(ROOT, db, ip, "TLS1.3", cert="b", expected_vlan=vlan)


def server(binary, family):
    assert {name for _, name in socket.if_nameindex()} == {"lo", "enroll0", "admin0"}
    ip = lab.V6 if family == 6 else lab.V4
    management.fixtures(ROOT)
    m1.build_peer(ROOT)
    offline = secrets.token_bytes(32)
    with lab.server(binary, ROOT, [ip], fragment_size=300) as db:
        enrollment.provision(ROOT, db)
        with db:
            db.execute("INSERT INTO local_operators VALUES ('offline',?,'admin',1)",
                       (hashlib.sha256(offline).digest(),))

    service = enrollment.Lab(binary, ROOT, [ip])
    configure(service, family)
    service.private.extend(token.hex().encode() for token in (offline, m3.VIEWER))
    (ROOT / "admin-token").write_bytes(m3.ADMIN)
    (ROOT / "viewer-token").write_bytes(m3.VIEWER)
    with service.process(), closing(sqlite3.connect(service.path)) as db:
        signal("ready")
        wait("requested")
        token = service.invite((ROOT / "request").read_bytes())
        (ROOT / "token").write_bytes(token)
        signal("invited")
        wait("changed")
        cert = (ROOT / "issued").read_text()
        assert len(cert) == 64 and bytes.fromhex(cert).hex() == cert
        grant = m1.authenticate(ROOT, db, ip, "TLS1.3", cert=cert)
        with m2.accounting(ip) as send:
            m2.acknowledge(send, m2.request(m2.START, grant))
        m2.owners(db, ("lab", grant))
        m1.authenticate(ROOT, db, ip, "TLS1.3", cert="b", expected_vlan=30)
        signal("drop")
        wait("outage")
        before = m3.snapshot(db)
        assert b"permission denied" in m3.revoke(binary, service.path, m3.VIEWER)[1]
        assert m3.snapshot(db) == before
        m3.revoke(binary, service.path, offline, expected=1)
        assert db.execute("SELECT actor,cert_id FROM certificate_revocations").fetchall() == [
            ("offline", cert)]
        check_clients(db, ip, cert, 30)
        committed = m3.snapshot(db)

    # The enrollment link stays down throughout restart and policy rollback.
    with service.process(), closing(sqlite3.connect(service.path)) as db:
        assert m3.snapshot(db) == committed
        check_clients(db, ip, cert, 30)
        signal("revoked")
        wait("rolled-back")
        assert not (ROOT / "up").exists()
        check_clients(db, ip, cert, 20)
        before = enrollment.snapshot(db)
        signal("restore")
        wait("up")
        signal("retry")
        wait("denied")
        wait("confirmed")
        assert enrollment.snapshot(db) == before
        check_clients(db, ip, cert, 20)
        m2.owners(db, ("lab", grant))
        assert not db.execute("PRAGMA foreign_key_check").fetchall()
    print(f"IPv{family} independent management rollback passed during enrollment link outage.")
    print("Restart preserved revocation. Invitation replay denied after link recovery.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("family", type=int, choices=(4, 6))
    parser.add_argument("role", choices=("server", "enroll", "admin"))
    args = parser.parse_args()
    if (not __debug__ or sys.platform != "linux" or os.geteuid() == 0 or m1.PIPE
            or not enrollment.HYBRID or not ROOT.is_dir() or ROOT.stat().st_uid != os.geteuid()):
        raise SystemExit("Run isolated-recovery.sh on a disposable Linux runner")
    os.umask(0o077)
    roles = {"server": server, "enroll": enroll, "admin": admin}
    roles[args.role](args.binary.resolve(), args.family)
