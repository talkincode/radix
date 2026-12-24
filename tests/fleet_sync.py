"""Keyless fleet snapshot export/import CLI roundtrip between independent stores."""
import argparse
import json
import os
from pathlib import Path
import sqlite3
import stat
import subprocess
import tempfile
from unittest.mock import patch

import m1_lab as lab


def cli(binary, *args, token=None, ok=True):
    data = None if token is None else token.hex().encode() + b"\n"
    result = subprocess.run([binary, *map(str, args)], input=data, capture_output=True, timeout=10)
    output = result.stdout + result.stderr
    if token is not None:
        assert token.hex().encode() not in output
    if ok:
        assert result.returncode == 0, (args, result.returncode, result.stderr)
        return json.loads(result.stdout) if result.stdout.strip().startswith(b"{") else result.stdout
    assert result.returncode != 0 and not result.stdout, (args, result.stdout, result.stderr)
    return result.stderr


def initialize(binary, root, name):
    directory = root / name
    directory.mkdir(mode=0o700)
    lab.fixtures(directory)
    with patch.object(lab, "PORT", 18580), lab.server(binary, directory, [lab.V4], port=18580):
        pass
    db = directory / "test.db"
    admin = cli(binary, "local-operator-bootstrap", "--database", db, "--id", "admin")
    admin = bytes.fromhex(admin.decode().strip())
    viewer = cli(binary, "local-operator-create", "--database", db, "--id", "viewer",
                 "--role", "viewer", token=admin)
    viewer = bytes.fromhex(viewer.decode().strip())
    return db, admin, viewer


def rows(db, sql):
    with sqlite3.connect(db) as conn:
        return conn.execute(sql).fetchall()


def identity(db):
    return dict(
        users=rows(db, "SELECT id,username,status FROM users ORDER BY id"),
        devices=rows(db, "SELECT id,user_id,status FROM devices ORDER BY id"),
        policies=rows(db, "SELECT device_id,vlan_id FROM device_policies ORDER BY device_id"),
        certs=rows(db, "SELECT id,issuer_id,hex(serial),user_id,device_id FROM certificates ORDER BY id"),
        fingerprints=rows(db, "SELECT cert_id,hex(fingerprint) FROM certificate_fingerprints ORDER BY cert_id"),
        revocations=rows(db, "SELECT cert_id FROM certificate_revocations ORDER BY cert_id"),
    )


def exercise(binary, root):
    hub, hub_admin, hub_viewer = initialize(binary, root, "hub")
    branch, branch_admin, branch_viewer = initialize(binary, root, "branch")
    cli(binary, "provision-user", "--database", hub, "--id", "alice", "--username", "Alice",
        "--kind", "contractor", "--department", "Field", token=hub_admin)
    cli(binary, "provision-device", "--database", hub, "--id", "dev-a", "--user", "alice",
        "--vlan", "30", token=hub_admin)
    cli(binary, "provision-user", "--database", hub, "--id", "bob", "--username", "Bob",
        token=hub_admin)
    cli(binary, "provision-device", "--database", hub, "--id", "dev-b", "--user", "bob",
        "--vlan", "40", token=hub_admin)
    with sqlite3.connect(hub) as conn:
        conn.execute("""INSERT INTO certificates VALUES
                        ('c1','ca',X'01','alice','dev-a',unixepoch()-600,unixepoch()+3600)""")
        conn.execute("INSERT INTO certificate_fingerprints VALUES ('c1', ?)", (bytes([0xAB]) * 32,))
        conn.execute("""INSERT INTO certificates VALUES
                        ('c2','ca',X'02','bob','dev-b',unixepoch()-600,unixepoch()+3600)""")
        conn.execute("INSERT INTO certificate_fingerprints VALUES ('c2', ?)", (bytes([0xCD]) * 32,))
        conn.execute("INSERT INTO certificate_revocations VALUES ('c2','owner','lost',unixepoch())")
        conn.commit()

    snapshot = root / "fleet.json"
    # Roles: a viewer may export (Audit) but cannot import.
    exported = cli(binary, "fleet-sync-export", "--database", hub, "--out", snapshot,
                   token=hub_viewer)
    assert exported["exported"] is True and exported["certificates"] == 2, exported
    assert exported["revocations"] == 1
    assert stat.S_IMODE(snapshot.stat().st_mode) == 0o600
    text = snapshot.read_text()
    doc = json.loads(text)
    assert doc["format"] == "radix-fleet-sync-v1"
    for private in ("PRIVATE KEY", "contact", "invitation"):
        assert private not in text
    before = snapshot.read_bytes()
    cli(binary, "fleet-sync-export", "--database", hub, "--out", snapshot, token=hub_admin,
        ok=False)
    assert snapshot.read_bytes() == before, "Export overwrote an existing snapshot"
    cli(binary, "fleet-sync-export", "--database", hub, "--out", root / "denied.json",
        token=os.urandom(32), ok=False)
    assert not (root / "denied.json").exists()

    branch_before = identity(branch)
    cli(binary, "fleet-sync-import", "--database", branch, "--snapshot", snapshot,
        token=branch_viewer, ok=False)
    cli(binary, "fleet-sync-import", "--database", branch, "--snapshot", snapshot,
        token=os.urandom(32), ok=False)
    assert identity(branch) == branch_before

    outcome = cli(binary, "fleet-sync-import", "--database", branch, "--snapshot", snapshot,
                  token=branch_admin)
    assert outcome["imported"] is True and outcome["certs_inserted"] == 2, outcome
    assert outcome["revocations_applied"] == 1
    hub_state, branch_state = identity(hub), identity(branch)
    for key in ("users", "devices", "policies", "certs", "fingerprints", "revocations"):
        expected = [row for row in hub_state[key]]
        actual = branch_state[key]
        if key in ("users", "devices", "policies"):
            # The branch keeps its own lab enrollment records.
            actual = [row for row in actual if row in expected]
        assert sorted(actual) == sorted(expected), (key, actual, expected)
    assert ("c2",) in branch_state["revocations"]

    # Replay is idempotent.
    replay = cli(binary, "fleet-sync-import", "--database", branch, "--snapshot", snapshot,
                 token=branch_admin)
    assert replay["certs_inserted"] == 0 and replay["already_revoked"] == 1, replay

    # A stale snapshot cannot re-enable a user disabled locally on the branch.
    with sqlite3.connect(branch) as conn:
        conn.execute("UPDATE users SET status='disabled' WHERE id='alice'")
        conn.commit()
    stale = cli(binary, "fleet-sync-import", "--database", branch, "--snapshot", snapshot,
                token=branch_admin)
    assert stale["revoked_protected"] >= 1, stale
    assert rows(branch, "SELECT status FROM users WHERE id='alice'") == [("disabled",)]

    # Audit failure rolls the whole import back.
    cli(binary, "provision-user", "--database", hub, "--id", "carol", "--username", "Carol",
        token=hub_admin)
    newer = root / "fleet-2.json"
    cli(binary, "fleet-sync-export", "--database", hub, "--out", newer, token=hub_admin)
    with sqlite3.connect(branch) as conn:
        conn.execute("""CREATE TRIGGER fail_fleet BEFORE INSERT ON audit_logs
                        WHEN NEW.action='fleet_snapshot_imported'
                        BEGIN SELECT RAISE(ABORT, 'injected'); END""")
        conn.commit()
    before_failure = identity(branch)
    cli(binary, "fleet-sync-import", "--database", branch, "--snapshot", newer,
        token=branch_admin, ok=False)
    assert identity(branch) == before_failure
    with sqlite3.connect(branch) as conn:
        conn.execute("DROP TRIGGER fail_fleet")
        conn.commit()
    retried = cli(binary, "fleet-sync-import", "--database", branch, "--snapshot", newer,
                  token=branch_admin)
    assert retried["users_upserted"] >= 1, retried
    assert rows(branch, "SELECT status FROM users WHERE id='carol'") == [("active",)]
    assert rows(branch, "SELECT status FROM users WHERE id='alice'") == [("disabled",)]

    # Malformed snapshots are rejected without changing the branch.
    unchanged = identity(branch)
    bad = root / "bad.json"
    for content in (b"{", json.dumps({**doc, "format": "other"}).encode(),
                    json.dumps({**doc, "extra": 1}).encode(),
                    json.dumps({**doc, "certificates": [{**doc["certificates"][0],
                                                          "fingerprint": "zz"}]}).encode()):
        bad.write_bytes(content)
        cli(binary, "fleet-sync-import", "--database", branch, "--snapshot", bad,
            token=branch_admin, ok=False)
    conflict = json.loads(text)
    conflict["users"] = [{**user, "username": "Mallory"} if user["id"] == "bob" else user
                         for user in conflict["users"]]
    bad.write_text(json.dumps(conflict))
    cli(binary, "fleet-sync-import", "--database", branch, "--snapshot", bad,
        token=branch_admin, ok=False)
    assert identity(branch) == unchanged
    cli(binary, "fleet-sync-import", "--database", branch, "--snapshot", snapshot,
        "--default-vlan", "5000", token=branch_admin, ok=False)
    cli(binary, "fleet-sync-export", "--database", root / "missing.db", "--out",
        root / "missing.json", token=hub_admin, ok=False)
    assert not (root / "missing.json").exists() and not (root / "missing.db").exists()
    print("Keyless fleet-sync-export/import CLI roundtrip, roles, replay, rollback passed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as directory:
        exercise(args.binary.resolve(), Path(directory))
