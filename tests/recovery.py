"""A04, A07, A08, A10 and A11. Rehearse an isolated upgrade and restore."""
import argparse
from contextlib import closing
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import tempfile

import m1
import m1_lab as lab
import m2
import m3


def install(binary, prefix):
    prefix.mkdir()
    cli = Path(shutil.copy(binary, prefix / "radix-server"))

    def check(flag):
        return subprocess.check_output([cli, flag], cwd=prefix, text=True, timeout=5).strip()

    version = check("--version")
    package = version.split()[1]
    assert version == f"radix-server {package} (core {package})"
    assert check("--self-check").startswith("offline self-check passed")
    assert list(prefix.iterdir()) == [cli]
    print("Relocated binary passed offline checks:", version)
    return cli


def bindings(db):
    tables = ("users", "certificates", "certificate_fingerprints", "device_policies",
              "local_operators", "session_addresses")
    return m3.snapshot(db) + [db.execute(f"SELECT * FROM {name} ORDER BY rowid").fetchall()
                              for name in tables]


def schema(db):
    # A non-unique index can share the name and columns of the unique index
    # protecting active bindings. Compare the full application definitions.
    return db.execute("""SELECT type,name,tbl_name,sql FROM sqlite_schema
                         WHERE name NOT GLOB 'sqlite_*' ORDER BY type,name""").fetchall()


def saved_rows(db):
    # Keep credential state in memory only. A matching audit tail cannot
    # establish that the restored permissions and invitation bindings match.
    tables = ("policy_history", "auth_traces", "grants", "tls_approvals",
              "browser_operators", "operator_passkeys", "enrollment_invitations",
              "certificate_issuances")
    # Startup rebuilds UDP source rows from configuration. Compare the saved
    # registry before startup, using logical keys rather than insertion order.
    devices = db.execute("SELECT id,enabled FROM nas_devices ORDER BY id").fetchall()
    endpoints = db.execute("""SELECT * FROM nas_endpoints
                              ORDER BY nas_id,purpose,transport,family,address,scope,port""").fetchall()
    return bindings(db) + [db.execute(f"SELECT * FROM {name} ORDER BY rowid").fetchall()
                            for name in tables] + [devices, endpoints]


def checkpoint(db):
    return schema(db), saved_rows(db)


def failed_start(driver, root, reason, **kwargs):
    try:
        with lab.server(driver, root, [lab.V4, lab.V6], **kwargs):
            raise AssertionError("Unexpected readiness")
    except RuntimeError:
        logs = (root / "service.log").read_bytes()
        assert reason in logs and b'"ready"' not in logs
        assert lab.KEY not in logs and b"PRIVATE KEY" not in logs


def legacy_fixture(driver, cli, root):
    # Build a real v6 schema. The v2 wrapper has no legacy NAS addresses to convert.
    migrations = Path(__file__).resolve().parents[1] / "crates/radix-store/migrations"

    def sql(number):
        [path] = migrations.glob(f"{number:03d}_*.sql")
        return path.read_text()

    path = root / "test.db"
    with closing(sqlite3.connect(path)) as db:
        db.executescript(sql(1))
        db.executescript(f"""
            PRAGMA foreign_keys=OFF;
            PRAGMA legacy_alter_table=ON;
            BEGIN IMMEDIATE;
            {sql(2)}
            DROP TABLE legacy_nas;
            PRAGMA user_version=2;
            COMMIT;
            PRAGMA legacy_alter_table=OFF;
            PRAGMA foreign_keys=ON;
        """)
        for number in range(3, 7):
            db.executescript(f"BEGIN IMMEDIATE;\n{sql(number)}\nCOMMIT;")
        m3.enroll(root, db)
        db.executescript("""
            INSERT INTO certificate_revocations VALUES ('renewed','owner','retired',unixepoch());
            CREATE TRIGGER keep_policy_history BEFORE DELETE ON device_policies
            BEGIN SELECT RAISE(ABORT, 'injected conflict'); END;
        """)
        before = bindings(db)

    # The CLI must refuse old schemas. Server startup fails after seeding history.
    assert b"current database unavailable" in m3.revoke(cli, path)[1]
    failed_start(driver, root, b"database unavailable or migration failed")
    with closing(sqlite3.connect(path)) as db:
        assert db.execute("PRAGMA user_version").fetchone() == (6,)
        assert not db.execute("SELECT 1 FROM sqlite_schema WHERE name='policy_history'").fetchone()
        assert bindings(db) == before
        db.execute("DROP TRIGGER keep_policy_history")
    return before


def backup(db, destination, *, progress=None):
    destination.touch(mode=0o600, exist_ok=False)
    with closing(sqlite3.connect(destination)) as target:
        db.backup(target, pages=1 if progress else -1, progress=progress)
        assert target.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
        assert not target.execute("PRAGMA foreign_key_check").fetchall()


def restore(source, destination, expected, *, progress=None):
    # Test harness only. Check the schema before reading any application table.
    definitions, rows = expected
    with closing(sqlite3.connect(source.as_uri() + "?mode=ro", uri=True)) as db:
        db.execute("BEGIN")
        if db.execute("PRAGMA user_version").fetchone() != (10,) or schema(db) != definitions:
            return False
        if saved_rows(db) != rows:
            return False
        # Use a private directory on the same filesystem. Link only the closed,
        # verified database and never replace a target created during the copy.
        with tempfile.TemporaryDirectory(dir=destination.parent) as directory:
            staged = Path(directory) / "copy.db"
            backup(db, staged, progress=progress)
            with closing(sqlite3.connect(staged)) as copy:
                assert checkpoint(copy) == expected
            for path in (staged, destination):
                if any(os.path.lexists(path.with_name(path.name + suffix))
                       for suffix in ("-wal", "-shm", "-journal")):
                    return False
            destination.hardlink_to(staged)
    return True


def reject_schema_drift(db, root, target, expected):
    """All three synthetic backups keep the audit and outbox at the current revision."""
    for name, change in (
        ("missing-queue", "DROP TRIGGER queue_revocation"),
        ("changed-index", """DROP INDEX accounting_active;
                             CREATE INDEX accounting_active ON accounting_bindings(nas_id,acct_session_id)
                             WHERE closed_at IS NULL"""),
        ("missing-table", "DROP TABLE operator_passkeys"),
    ):
        candidate = root / f"{name}.db"
        backup(db, candidate)
        with closing(sqlite3.connect(candidate)) as altered:
            altered.executescript(change)
            assert altered.execute("PRAGMA user_version").fetchone() == (10,)
            assert altered.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
            assert not altered.execute("PRAGMA foreign_key_check").fetchall()
            assert m3.snapshot(altered) == m3.snapshot(db)
            if name != "missing-table":
                assert saved_rows(altered) == saved_rows(db)
        assert not restore(candidate, target, expected) and not target.exists()
    assert checkpoint(db) == expected


def retry_restore(source, target, expected):
    """Interrupt a real page copy, then retry without overwriting any existing file."""
    class Interrupted(Exception):
        pass

    def interrupt(status, remaining, total):
        assert status == sqlite3.SQLITE_OK and 0 < remaining < total
        assert not target.exists()
        raise Interrupted

    before = set(target.parent.iterdir())
    try:
        restore(source, target, expected, progress=interrupt)
    except Interrupted:
        assert set(target.parent.iterdir()) == before
    else:
        raise AssertionError("Restore did not stop mid-copy")

    for suffix in ("-wal", "-shm", "-journal"):
        leftover = target.with_name(target.name + suffix)
        leftover.touch(mode=0o600, exist_ok=False)
        assert not restore(source, target, expected) and not target.exists()
        assert set(target.parent.iterdir()) == before | {leftover}
        leftover.unlink()

    assert restore(source, target, expected)
    original = target.stat()
    assert original.st_mode & 0o077 == 0
    try:
        restore(source, target, expected)
    except FileExistsError:
        assert target.stat().st_ino == original.st_ino
        assert set(target.parent.iterdir()) == before | {target}
    else:
        raise AssertionError("Existing restore target replaced")
    with closing(sqlite3.connect(target)) as db:
        assert checkpoint(db) == expected


def reject_registry_drift(db, root, target, expected):
    """Change only NAS state on disposable copies with up-to-date revocations."""
    sources = db.execute("""SELECT family FROM nas_endpoints WHERE nas_id='lab'
                            AND purpose='source' AND transport='udp' AND enabled=1
                            ORDER BY family""").fetchall()
    assert sources == [(4,), (6,)]
    for name, statement, args in (
        ("disabled-nas", "UPDATE nas_devices SET enabled=0 WHERE id='lab' AND enabled=1", ()),
        ("missing-v4", "DELETE FROM nas_endpoints WHERE nas_id='lab' AND family=?", (4,)),
        ("missing-v6", "DELETE FROM nas_endpoints WHERE nas_id='lab' AND family=?", (6,)),
    ):
        candidate = root / f"{name}.db"
        backup(db, candidate)
        with closing(sqlite3.connect(candidate)) as altered:
            altered.execute("PRAGMA foreign_keys=ON")
            with altered:
                assert altered.execute(statement, args).rowcount == 1
            assert altered.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
            assert not altered.execute("PRAGMA foreign_key_check").fetchall()
            assert bindings(altered) == bindings(db)
        assert not restore(candidate, target, expected) and not target.exists()
    assert checkpoint(db) == expected


def exercise(binary, root):
    cli = install(binary, root / "bin")
    driver = binary.parent / "examples/packet_driver" if m1.PIPE else cli
    live, recovered = root / "live", root / "recovered"
    live.mkdir()
    m1.build_peer(live)
    lab.fixtures(live)
    before = legacy_fixture(driver, cli, live)
    stale, latest = root / "before.db", root / "after.db"
    recovered.mkdir()
    target = recovered / "test.db"
    with lab.server(driver, live, [lab.V4, lab.V6], fragment_size=300, crash=True) as db:
        assert bindings(db) == before
        assert dict(db.execute("SELECT device_id,vlan_id FROM policy_history")) == {
            m3.DEVICE: 10, "b": 20}
        print("Failed v6 upgrade rolled back and retry preserved credential bindings")
        good_config = (live / "radix.toml").read_bytes()
        m1.authenticate(live, db, lab.V6, "TLS1.3", cert="renewed", expected="reject_revoked")
        grant = m1.authenticate(live, db, lab.V6, "TLS1.3")
        with m2.accounting(lab.V6) as send:
            m2.acknowledge(send, m2.request(m2.START, grant, addresses=(m2.FIRST, m2.V4_HOST)))
            m2.acknowledge(send, m2.request(m2.INTERIM, grant, addresses=(m2.ROTATED,)))
        before = checkpoint(db)
        backup(db, stale)
        assert b"permission denied" in m3.revoke(cli, live / "test.db", m3.VIEWER)[1]
        assert checkpoint(db) == before
        m3.revoke(cli, live / "test.db", expected=1)
        assert sorted(db.execute("""SELECT cert_id,reason FROM certificate_revocations
                                   JOIN revocation_outbox USING(cert_id)""")) == [
            ("a", "lost"), ("renewed", "retired")]
        preserved = bindings(db)
        expected = checkpoint(db)
        backup(db, latest)
        reject_registry_drift(db, root, target, expected)
        reject_schema_drift(db, root, target, expected)

    # Treat the original database as lost. Retain the lab keys and client
    # fixtures separately. Never copy the SQLite files or WAL.
    for filename in ("server.key", "server.pem", "ca.pem", "peer", "a.pem", "a.key",
                     "renewed.pem", "renewed.key", "b.pem", "b.key"):
        shutil.copy(live / filename, recovered)
    assert not restore(stale, target, expected) and not target.exists()
    retry_restore(latest, target, expected)
    print("Schema drift rejected. Interrupted restore retried without replacing the verified database.")
    print("Disabled NAS and missing IPv4 or IPv6 sources rejected before restore")
    failed_start(cli, recovered, b"invalid EAP-TLS settings", mode="invalid")
    print("Stale backup blocked, fresh backup restored and invalid TLS settings refused")

    for ips in ([lab.V4, lab.V6], [lab.V4], [lab.V6]):
        with lab.server(driver, recovered, ips, fragment_size=300) as db:
            if len(ips) == 2:
                assert (recovered / "radix.toml").read_bytes() == good_config
                assert checkpoint(db) == expected
            assert bindings(db) == preserved
            m3.revoke(cli, target, expected=0)
            m2.owners(db, ("lab", grant))
            m2.addresses(db, grant, m2.FIRST, m2.V4_HOST, m2.ROTATED)
            for ip in ips:
                for cert in ("a", "renewed"):
                    m1.authenticate(recovered, db, ip, "TLS1.3", cert=cert, expected="reject_revoked")
                m1.authenticate(recovered, db, ip, "TLS1.3", cert="b", expected_vlan=20)
            assert bindings(db) == preserved
        print("Restart denied both A credentials and authorized B on VLAN 20", ips)
    print("Endpoint access, isolation and live enforcement remain unknown")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    args = parser.parse_args()
    if not __debug__:
        raise SystemExit("Assertions required")
    print("Test transport:", "handler and TLS pipes (no socket evidence)" if m1.PIPE
          else "UDP loopback")
    with tempfile.TemporaryDirectory() as directory:
        exercise(args.binary.resolve(), Path(directory).resolve())
