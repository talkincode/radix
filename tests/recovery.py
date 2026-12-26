"""A03, A04, A07, A08 and A10. Rehearse an isolated upgrade and restore."""
import argparse
from contextlib import closing
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import tempfile

import diagnostics
import m1
import m1_lab as lab
import m2
import m3


def install(binary, prefix):
    prefix.mkdir()
    cli = Path(shutil.copy(binary, prefix / binary.name))

    def check(flag):
        return subprocess.check_output([cli, flag], cwd=prefix, text=True, timeout=5).strip()

    version = check("--version")
    package = version.split()[1]
    assert version == f"{binary.name} {package} (core {package})"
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


def trace_sequence(db):
    # A deleted trace can leave the allocator ahead of MAX(id). sqlite_sequence
    # has no type constraint, and Python considers 2 and 2.0 equal.
    return db.execute("""SELECT typeof(seq),seq FROM sqlite_sequence
                         WHERE name='auth_traces' ORDER BY rowid""").fetchall()


def saved_rows(db):
    # Keep credential state in memory only. A matching audit tail cannot
    # establish that the restored permissions and invitation bindings match.
    tables = ("policy_history", "auth_traces", "grants", "tls_approvals",
              "browser_operators", "operator_passkeys", "enrollment_invitations",
              "certificate_issuances", "device_profiles", "enforcement_observations",
              "external_events")
    # Startup rebuilds UDP source rows from configuration. Compare the saved
    # registry before startup, using logical keys rather than insertion order.
    devices = db.execute("SELECT id,enabled FROM nas_devices ORDER BY id").fetchall()
    endpoints = db.execute("""SELECT * FROM nas_endpoints
                              ORDER BY nas_id,purpose,transport,family,address,scope,port""").fetchall()
    return bindings(db) + [db.execute(f"SELECT * FROM {name} ORDER BY rowid").fetchall()
                            for name in tables] + [devices, endpoints]


def checkpoint(db):
    return schema(db), saved_rows(db), trace_sequence(db)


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
    definitions, rows, sequence = expected
    with closing(sqlite3.connect(source.as_uri() + "?mode=ro", uri=True)) as db:
        db.execute("BEGIN")
        if db.execute("PRAGMA user_version").fetchone() != (17,) or schema(db) != definitions:
            return False
        if trace_sequence(db) != sequence or saved_rows(db) != rows:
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
            assert altered.execute("PRAGMA user_version").fetchone() == (17,)
            assert altered.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
            assert not altered.execute("PRAGMA foreign_key_check").fetchall()
            assert m3.snapshot(altered) == m3.snapshot(db)
            if name != "missing-table":
                assert saved_rows(altered) == saved_rows(db)
        assert not restore(candidate, target, expected) and not target.exists()
    assert checkpoint(db) == expected


def retire_test_trace(db):
    # Leave a gap without touching any real authentication or accounting row.
    with db:
        trace = db.execute("""INSERT INTO auth_traces
            (nas_id,family,identifier,decision,eap,framed_count)
            VALUES ('lab',6,1,'reject_unsupported',0,0)""").lastrowid
    with db:
        assert db.execute("DELETE FROM auth_traces WHERE id=?", (trace,)).rowcount == 1
    assert trace_sequence(db) == [("integer", trace)]
    assert db.execute("SELECT max(id) FROM auth_traces").fetchone()[0] < trace
    return trace


def reject_sequence_drift(db, root, target, expected):
    """Change only the trace allocator on disposable copies of the current backup."""
    for name, change in (
        ("missing", "DELETE FROM sqlite_sequence"),
        ("rewound", "UPDATE sqlite_sequence SET seq=(SELECT max(id) FROM auth_traces)"),
        ("exhausted", "UPDATE sqlite_sequence SET seq=9223372036854775807"),
        ("real", "UPDATE sqlite_sequence SET seq=CAST(seq AS REAL)"),
        ("duplicate", "INSERT INTO sqlite_sequence SELECT name,seq FROM sqlite_sequence"),
    ):
        candidate = root / f"trace-{name}.db"
        backup(db, candidate)
        with closing(sqlite3.connect(candidate)) as altered:
            with altered:
                assert altered.execute(change + " WHERE name='auth_traces'").rowcount == 1
            assert altered.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
            assert not altered.execute("PRAGMA foreign_key_check").fetchall()
            assert schema(altered) == schema(db)
            assert saved_rows(altered) == saved_rows(db)
            assert trace_sequence(altered) != trace_sequence(db)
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


def reuse_after_restore(driver, cli, root, grant, retired):
    shared = (m2.FIRST, m2.V4_HOST)
    stacks = [lab.V4, lab.V6]
    with lab.server(driver, root, stacks, fragment_size=300) as db, m2.accounting(lab.V4) as send:
        protected = m3.snapshot(db)[:4]
        other = m1.authenticate(root, db, lab.V4, "TLS1.3", cert="b", expected_vlan=20)
        old = diagnostics.event(db, grant, "lab", 6, 10, "TLS1.3")
        current = diagnostics.event(db, other, "lab", 4, 20, "TLS1.3")
        assert old["trace_id"] < retired < current["trace_id"]
        start = m2.request(m2.START, other, addresses=shared)
        m2.fail_then_retry(db, send, start, "INSERT ON session_addresses")
        m2.owners(db, ("lab", other))

    with lab.server(driver, root, stacks, fragment_size=300) as db, m2.accounting(lab.V6) as send:
        for status in (m2.STOP, m2.START, m2.INTERIM):
            m2.acknowledge(send, m2.request(status, grant, addresses=(m2.ROTATED,)))
            m2.owners(db, ("lab", other))
        m2.addresses(db, grant, *shared, m2.ROTATED, expired=True)
        m2.addresses(db, other, *shared)
        assert db.execute("""SELECT grant_id,accept_trace_id,closed_at IS NULL
                             FROM accounting_bindings WHERE nas_id='lab'
                             ORDER BY accept_trace_id""").fetchall() == [
            (grant.decode(), old["trace_id"], 0), (other.decode(), current["trace_id"], 1)]
        old.update(closed=True, revoked=True)
        for token in (m3.ADMIN, m3.VIEWER):
            for address in shared:
                assert diagnostics.audit(cli, db, address, token=token) == [current, old]
            assert diagnostics.audit(cli, db, m2.ROTATED, token=token) == [old]
        assert not db.execute("SELECT 1 FROM auth_traces WHERE id=?", (retired,)).fetchone()
        assert m3.snapshot(db)[:4] == protected
    print("Restore rejected five trace counter changes. B retained the reused session after restart.")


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
        retired = retire_test_trace(db)
        before = checkpoint(db)
        backup(db, stale)
        native_stale = root / "before-revocation.db"
        run_cli(cli, ["backup", "--database", str(live / "test.db"),
                      "--output", str(native_stale)], m3.ADMIN)
        assert b"permission denied" in m3.revoke(cli, live / "test.db", m3.VIEWER)[1]
        assert checkpoint(db) == before
        m3.revoke(cli, live / "test.db", expected=1)
        assert sorted(db.execute("""SELECT cert_id,reason FROM certificate_revocations
                                   JOIN revocation_outbox USING(cert_id)""")) == [
            ("a", "lost"), ("renewed", "retired")]
        preserved = bindings(db)
        expected = checkpoint(db)
        backup(db, latest)
        reject_sequence_drift(db, root, target, expected)
        reject_registry_drift(db, root, target, expected)
        reject_schema_drift(db, root, target, expected)

    # Recover the killed server's WAL before taking an independent checkpoint.
    # Neither pruning nor a new authentication can advance the revision here.
    native_latest = root / "after-revocation.db"
    trusted = root / "after-revocation.json"
    restored = root / "native-boot"
    restored.mkdir(mode=0o700)
    with lab.server(driver, live, [lab.V4, lab.V6], fragment_size=300) as db:
        assert checkpoint(db) == expected
        for command, output in (("checkpoint", trusted), ("backup", native_latest)):
            run_cli(cli, [command, "--database", str(live / "test.db"),
                          "--output", str(output)], m3.ADMIN)
    destination = restored / "test.db"
    for source, code in ((native_stale, 1), (native_latest, 0)):
        run_cli(cli, ["restore-check", "--backup", str(source),
                      "--checkpoint", str(trusted), "--restore-to", str(destination)],
                m3.ADMIN, expected=code)
        assert destination.exists() == (code == 0)
    for filename in ("server.key", "server.pem", "ca.pem", "peer", "a.pem", "a.key",
                     "renewed.pem", "renewed.key", "b.pem", "b.key"):
        shutil.copy(live / filename, restored)
    with lab.server(driver, restored, [lab.V4, lab.V6], fragment_size=300) as db:
        assert checkpoint(db) == expected
        for ip in (lab.V4, lab.V6):
            for cert in ("a", "renewed"):
                m1.authenticate(restored, db, ip, "TLS1.3", cert=cert, expected="reject_revoked")
            m1.authenticate(restored, db, ip, "TLS1.3", cert="b", expected_vlan=20)
    print("Post-crash checkpoint refused pre-revocation backup and restored A denial and B access")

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
    reuse_after_restore(driver, cli, recovered, grant, retired)
    exercise_native_retention_and_backup_cli(driver, cli, root, recovered, grant)
    print("Endpoint access, isolation and live enforcement remain unknown")


def run_cli(cli, args, token, expected=0):
    reply = subprocess.run(
        [cli, *args],
        input=token.hex().encode() + b"\n",
        capture_output=True,
        timeout=10,
    )
    assert reply.returncode == expected, (args, reply.returncode, reply.stderr, reply.stdout)
    return reply


def exercise_native_retention_and_backup_cli(driver, cli, root, recovered, closed_grant):
    db_path = recovered / "test.db"
    native_root = root / "native-recovery"
    native_root.mkdir(mode=0o700)
    pre_prune = native_root / "pre-prune.db"
    post_prune = native_root / "post-prune.db"
    post_prune_cp = native_root / "post-prune.standalone.json"
    restored_dir = native_root / "restored-host"
    restored_dir.mkdir(mode=0o700)
    restored_db = restored_dir / "test.db"

    with lab.server(driver, recovered, [lab.V4, lab.V6], fragment_size=300) as db:
        seq_before = trace_sequence(db)
        old_ts = int(db.execute("SELECT unixepoch() - 7200").fetchone()[0])
        with db:
            # Seed one old unreferenced trace, one old closed-session address, and
            # one expired unredeemed invitation while keeping active/bound evidence.
            db.execute("""
                INSERT INTO auth_traces(created_at,nas_id,family,identifier,decision,eap,framed_count)
                VALUES (?,'lab',6,99,'reject_unsupported',0,0)
            """, (old_ts,))
            db.execute("""
                INSERT INTO session_addresses
                VALUES (?,6,X'20010db8000000000000000000000099',128,'acct',?,?,?)
            """, (closed_grant.decode(), old_ts - 60, old_ts - 30, old_ts))
            (b_user,) = db.execute("SELECT user_id FROM devices WHERE id='b'").fetchone()
            (admin_actor,) = db.execute("SELECT id FROM local_operators WHERE role='admin' AND enabled=1 LIMIT 1").fetchone()
            db.execute("""
                INSERT INTO enrollment_invitations
                (token_hash,csr_hash,device_id,user_id,actor,renewal,recovery,created_at,expires_at)
                VALUES (X'1111111111111111111111111111111111111111111111111111111111111111',
                        X'2222222222222222222222222222222222222222222222222222222222222222',
                        'b',?,?,0,0,?,?)
            """, (b_user, admin_actor, old_ts - 100, old_ts))
        expected_trace_floor = trace_sequence(db)[0][1]
        assert expected_trace_floor > seq_before[0][1]

        # Online backup requires admin while the WAL server stays running.
        run_cli(cli, ["backup", "--database", str(db_path), "--output", str(pre_prune)], m3.VIEWER, expected=1)
        assert not pre_prune.exists()
        run_cli(cli, ["backup", "--database", str(db_path), "--output", str(pre_prune)], m3.ADMIN)
        assert (pre_prune.stat().st_mode & 0o077) == 0

        # Retention pruning dry-run & role checks.
        run_cli(
            cli,
            ["prune-retention", "--database", str(db_path), "--trace-max-age-secs", "3600"],
            m3.VIEWER,
            expected=1,
        )
        dry = json.loads(run_cli(
            cli,
            [
                "prune-retention", "--database", str(db_path),
                "--trace-max-age-secs", "3600",
                "--address-max-age-secs", "3600",
                "--invitation-max-age-secs", "3600",
                "--dry-run",
            ],
            m3.ADMIN,
        ).stdout)
        assert dry["dry_run"] is True and dry["audit_id"] is None
        assert dry["traces_pruned"] == 1
        assert dry["session_addresses_pruned"] == 1
        assert dry["invitations_pruned"] == 1

        # Injected audit failure rolls back all pruning atomically.
        with db:
            db.execute("""
                CREATE TRIGGER fail_retention_audit BEFORE INSERT ON audit_logs
                WHEN NEW.action='retention_pruned'
                BEGIN SELECT RAISE(ABORT, 'injected failure'); END
            """)
        run_cli(
            cli,
            [
                "prune-retention", "--database", str(db_path),
                "--trace-max-age-secs", "3600",
                "--address-max-age-secs", "3600",
                "--invitation-max-age-secs", "3600",
            ],
            m3.ADMIN,
            expected=1,
        )
        assert db.execute("SELECT count(*) FROM auth_traces WHERE identifier=99 AND decision='reject_unsupported'").fetchone() == (1,)
        with db:
            db.execute("DROP TRIGGER fail_retention_audit")

        pruned = json.loads(run_cli(
            cli,
            [
                "prune-retention", "--database", str(db_path),
                "--trace-max-age-secs", "3600",
                "--address-max-age-secs", "3600",
                "--invitation-max-age-secs", "3600",
            ],
            m3.ADMIN,
        ).stdout)
        assert pruned["dry_run"] is False and pruned["audit_id"] is not None
        assert (pruned["traces_pruned"], pruned["session_addresses_pruned"], pruned["invitations_pruned"]) == (1, 1, 1)
        assert trace_sequence(db) == [("integer", expected_trace_floor)]
        assert db.execute("SELECT count(*) FROM revocation_outbox").fetchone() == (2,)
        assert db.execute("SELECT count(*) FROM audit_logs WHERE action='retention_pruned'").fetchone() == (1,)

        run_cli(cli, ["checkpoint", "--database", str(db_path), "--output", str(post_prune_cp)], m3.ADMIN)
        run_cli(cli, ["backup", "--database", str(db_path), "--output", str(post_prune)], m3.ADMIN)

    # Stale pre-prune backup is rejected against post-prune checkpoint; viewer denied restore.
    run_cli(
        cli,
        ["restore-check", "--backup", str(pre_prune), "--checkpoint", str(post_prune_cp), "--restore-to", str(restored_db)],
        m3.ADMIN,
        expected=1,
    )
    assert not restored_db.exists()
    run_cli(
        cli,
        ["restore-check", "--backup", str(post_prune), "--checkpoint", str(post_prune_cp), "--restore-to", str(restored_db)],
        m3.VIEWER,
        expected=1,
    )
    assert not restored_db.exists()
    run_cli(
        cli,
        [
            "restore-check",
            "--backup", str(post_prune),
            "--checkpoint", str(native_root / "post-prune.db.checkpoint.json"),
            "--restore-to", str(restored_db),
        ],
        m3.ADMIN,
    )
    assert (restored_db.stat().st_mode & 0o077) == 0
    for suffix in ("-wal", "-shm", "-journal"):
        assert not os.path.lexists(restored_db.with_name(restored_db.name + suffix))

    # Boot restored DB on a clean host directory and verify IPv4 & IPv6 decisions.
    for filename in ("radix.toml", "server.key", "server.pem", "ca.pem", "peer",
                     "a.pem", "a.key", "renewed.pem", "renewed.key", "b.pem", "b.key"):
        shutil.copy(recovered / filename, restored_dir)
    with lab.server(driver, restored_dir, [lab.V4, lab.V6], fragment_size=300) as db:
        for ip in (lab.V4, lab.V6):
            for cert in ("a", "renewed"):
                m1.authenticate(restored_dir, db, ip, "TLS1.3", cert=cert, expected="reject_revoked")
            m1.authenticate(restored_dir, db, ip, "TLS1.3", cert="b", expected_vlan=20)
    print("Native retention pruning, online WAL backup and checkpoint restore passed.")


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
