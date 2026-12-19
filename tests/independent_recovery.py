"""A04, A07, A08 and A11. Recover through a separate local operator during an HTTPS outage."""
import argparse
from contextlib import closing
import hashlib
from pathlib import Path
import secrets
import shutil
import sqlite3
import tempfile

import diagnostics
import enrollment
import m1
import m1_lab as lab
import m2
import m3
import management
import recovery


def exercise(binary, root, ips):
    live, restored = root / "live", root / "restored"
    live.mkdir()
    management.fixtures(live)
    m1.build_peer(live)
    admin = management.Management(binary, live, ips)
    issuer = enrollment.Lab(binary, live, ips)
    # The offline operator token never goes to either HTTPS service.
    offline = secrets.token_bytes(32)
    first, last = ips[0], ips[-1]
    with lab.server(admin.driver, live, ips, fragment_size=300) as db:
        enrollment.provision(live, db)
        with db:
            db.execute("INSERT INTO local_operators VALUES ('recovery',?,'admin',1)",
                       (hashlib.sha256(offline).digest(),))

    request = enrollment.csr(live, "initial")
    pending = enrollment.csr(live, "pending")
    with issuer.service() as db:
        invitation = issuer.invite(request)
        cert = enrollment.install(live, "initial", issuer.post(first, invitation, request), "ca")
        renewal = issuer.invite(pending)
        grant = m1.authenticate(live, db, first, "TLS1.3", cert=cert)
        event = diagnostics.event(db, grant, "lab", 6 if first == lab.V6 else 4, 10, "TLS1.3")
        with m2.accounting(first) as send:
            m2.acknowledge(send, m2.request(m2.START, grant, addresses=(m2.FIRST,)))

    with admin.service() as db:
        change = dict(device="b", expected_version=1, vlan=30)
        assert admin.post(last, management.SET, change) == dict(vlan=30, policy_version=2)
        m1.authenticate(live, db, last, "TLS1.3", cert="b", expected_vlan=30)

    # Both HTTPS configurations fail startup. Only the RADIUS service runs
    # during the outage. Use the local CLI without the management certificate.
    issuer.invalid_startup()
    admin.invalid_startup()
    stale, current = root / "stale.db", root / "current.db"
    with lab.server(admin.driver, live, ips, fragment_size=300, crash=True) as db:
        assert diagnostics.audit(binary, db, m2.FIRST) == [event]
        before = recovery.checkpoint(db)
        recovery.backup(db, stale)
        assert b"permission denied" in m3.revoke(binary, admin.path, m3.VIEWER)[1]
        assert recovery.checkpoint(db) == before
        m3.revoke(binary, admin.path, offline, expected=1)
        assert db.execute("SELECT actor,cert_id FROM certificate_revocations").fetchall() == [
            ("recovery", cert)]
        event["revoked"] = True
        assert diagnostics.audit(binary, db, m2.FIRST, token=offline) == [event]
        for ip in ips:
            m1.authenticate(live, db, ip, "TLS1.3", cert=cert, expected="reject_revoked")
            m1.authenticate(live, db, ip, "TLS1.3", cert="a", expected="reject_unregistered")
            m1.authenticate(live, db, ip, "TLS1.3", cert="b", expected_vlan=30)
        expected = recovery.checkpoint(db)
        receipts = enrollment.snapshot(db)
        recovery.backup(db, current)

    # Trusted host restore, not a server API. The independent checkpoint is
    # a test oracle. A stale backup must never reach a running service.
    restored.mkdir()
    target = restored / "test.db"
    assert not recovery.restore(stale, target, expected) and not target.exists()
    assert recovery.restore(current, target, expected)
    with closing(sqlite3.connect(target)) as db:
        assert enrollment.snapshot(db) == receipts
        m3.revoke(binary, target, offline, expected=0)
        assert diagnostics.audit(binary, db, m2.FIRST, token=offline) == [event]
        assert recovery.checkpoint(db) == expected
    for filename in ("radix.toml", "peer", "ca.pem", "ca.key", "server.pem", "server.key",
                     "other.pem", "operator.key", "operator.pem", "b.key", "b.pem",
                     f"{cert}.key", f"{cert}.pem"):
        shutil.copy(live / filename, restored)

    # Bring management back first. Roll back B without opening enrollment
    # or unwinding the offline revocation of A.
    admin = management.Management(binary, restored, ips)
    rollback = dict(device="b", expected_version=2, restore_version=1)
    with admin.service() as db:
        assert admin.post(last, management.GET, dict(device="b"), token=m3.VIEWER) == dict(
            vlan=30, policy_version=2)
        admin.post(last, management.ROLLBACK, rollback, token=m3.VIEWER, expected=403)
        admin.post(last, management.ROLLBACK, rollback, cert=None, expected=None)
        assert recovery.checkpoint(db) == expected
        assert admin.post(last, management.ROLLBACK, rollback) == dict(vlan=20, policy_version=3)
        assert admin.post(last, management.GET, dict(device="b")) == dict(vlan=20, policy_version=3)
        committed = recovery.checkpoint(db)
        admin.post(last, management.ROLLBACK, rollback, expected=409)
        assert recovery.checkpoint(db) == committed
        assert admin.post(last, management.SEARCH, dict(address=m2.FIRST, limit=1)) == [event]

    issuer = enrollment.Lab(binary, restored, ips)
    with issuer.service() as db:
        assert recovery.checkpoint(db) == committed
        before = enrollment.snapshot(db)
        for ip in ips:
            issuer.post(ip, invitation, request, expected=403)
            issuer.post(ip, renewal, pending, renew=True, cert=cert, expected=403)
            m1.authenticate(restored, db, ip, "TLS1.3", cert=cert, expected="reject_revoked")
            m1.authenticate(restored, db, ip, "TLS1.3", cert="b", expected_vlan=20)
        assert enrollment.snapshot(db) == before
        assert diagnostics.audit(binary, db, m2.FIRST) == [event]
    print("Offline revocation, stale restore refusal and authenticated policy rollback passed", ips)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    args = parser.parse_args()
    if not __debug__:
        raise SystemExit("Assertions required")
    print("Test transport:", "handler and TLS pipes (no socket evidence)" if m1.PIPE
          else "HTTPS and UDP loopback")
    for stack in m1.STACKS:
        with tempfile.TemporaryDirectory() as directory:
            exercise(args.binary.resolve(), Path(directory).resolve(), stack)
    print("Off-network access, hardware admission and loss of live traffic remain unknown.")
