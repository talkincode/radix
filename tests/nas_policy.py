"""A03, A08, A10 and M4. Manage, roll back, list, page override history and audit per-NAS policy overrides over mTLS HTTPS and the local CLI."""
import argparse
import ipaddress
import json
import secrets
import sqlite3
import subprocess
from pathlib import Path
import tempfile

import m1
import m1_lab as lab
import m2
import m3
import management

NAS_GET = "/v1/policy/nas/get"
NAS_SET = "/v1/policy/nas/set"
NAS_CLEAR = "/v1/policy/nas/clear"
NAS_ROLLBACK = "/v1/policy/nas/rollback"
NAS_LIST = "/v1/policy/nas/list"


def snapshot(db):
    return {
        table: db.execute(f"SELECT * FROM {table} ORDER BY rowid").fetchall()
        for table in ("nas_device_policies", "nas_policy_history", "device_policies", "audit_logs")
    }


def exercise(binary, root, ips):
    management.fixtures(root)
    m1.build_peer(root)
    test = management.Management(binary, root, ips)
    with lab.server(test.driver, root, ips, fragment_size=300) as db:
        m3.enroll(root, db)
    branch_endpoints = ["127.0.0.2"] if ips == [lab.V4] else ["::2"] if ips == [lab.V6] else ["127.0.0.2", "::2"]
    radix_toml = root / "radix.toml"
    radix_toml.write_text(
        radix_toml.read_text()
        + f"""
[[nas]]
id = "branch-b"
enabled = true
endpoints = {json.dumps(branch_endpoints)}
secret_env = "RADIX_TEST_SECRET"
"""
    )

    ip = ips[0]
    family = 6 if ip == lab.V6 else 4

    def post(route, data, **options):
        return test.post(ip, route, data, **options)

    with test.service() as db, m2.accounting(ip) as send:
        key = dict(nas_id="lab", device=m3.DEVICE)
        # Initial state: no per-NAS override; both admin and viewer can read.
        for token in (m3.ADMIN, m3.VIEWER):
            assert post(NAS_GET, key, token=token) == {"override": None}
        for token in (test.unknown, m3.DISABLED):
            post(NAS_GET, key, token=token, expected=403)
            post(NAS_SET, dict(key, expected_version=0, vlan=120), token=token, expected=403)
            post(NAS_CLEAR, dict(key, expected_version=1), token=token, expected=403)
        # Viewer cannot mutate per-NAS overrides.
        post(NAS_SET, dict(key, expected_version=0, vlan=120), token=m3.VIEWER, expected=403)
        post(NAS_CLEAR, dict(key, expected_version=1), token=m3.VIEWER, expected=403)

        # Reject malformed inputs and unknown NAS/device conflicts.
        for bad in (
            {},
            dict(nas_id="bad nas", device=m3.DEVICE),
            dict(nas_id="", device=m3.DEVICE),
            dict(nas_id="lab", device=""),
            dict(key, extra=1),
        ):
            post(NAS_GET, bad, expected=400)
        for bad in (
            dict(key, expected_version=-1, vlan=120),
            dict(key, expected_version=0, vlan=0),
            dict(key, expected_version=0, vlan=4095),
            dict(nas_id="bad nas", device=m3.DEVICE, expected_version=0, vlan=120),
        ):
            post(NAS_SET, bad, expected=400)
        post(NAS_CLEAR, dict(key, expected_version=0), expected=400)
        post(NAS_SET, dict(nas_id="missing", device=m3.DEVICE, expected_version=0, vlan=120), expected=409)
        post(NAS_SET, dict(nas_id="lab", device="missing", expected_version=0, vlan=120), expected=409)
        post(NAS_CLEAR, dict(key, expected_version=1), expected=409)

        # Create initial per-NAS override and verify live EAP-TLS returns override VLAN 120.
        assert post(NAS_SET, dict(key, expected_version=0, vlan=120)) == {
            "vlan": 120,
            "policy_version": 1,
        }
        assert post(NAS_GET, key, token=m3.VIEWER) == {
            "override": {"vlan": 120, "policy_version": 1}
        }
        # Duplicate initial creation fails with Conflict.
        post(NAS_SET, dict(key, expected_version=0, vlan=130), expected=409)

        grant_override = m1.authenticate(root, db, ip, "TLS1.3", expected_vlan=120)
        test.private.append(grant_override)
        m2.acknowledge(send, m2.request(m2.START, grant_override, addresses=(m2.FIRST, m2.V4_HOST)))

        # Audit failure rolls back NAS override update cleanly; retry succeeds.
        before_update = snapshot(db)
        with db:
            db.execute(
                """CREATE TRIGGER fail_nas_set_audit BEFORE INSERT ON audit_logs
                   WHEN NEW.action='nas_policy_set'
                   BEGIN SELECT RAISE(ABORT, 'injected'); END"""
            )
        try:
            post(NAS_SET, dict(key, expected_version=1, vlan=125), expected=503)
            assert snapshot(db) == before_update
        finally:
            with db:
                db.execute("DROP TRIGGER fail_nas_set_audit")
        assert post(NAS_SET, dict(key, expected_version=1, vlan=125)) == {
            "vlan": 125,
            "policy_version": 2,
        }
        grant_v2 = m1.authenticate(root, db, ip, "TLS1.3", expected_vlan=125)
        test.private.append(grant_v2)

        # Audit failure rolls back NAS override clear cleanly; retry clears and restores global VLAN 10.
        before_clear = snapshot(db)
        with db:
            db.execute(
                """CREATE TRIGGER fail_nas_clear_audit BEFORE INSERT ON audit_logs
                   WHEN NEW.action='nas_policy_cleared'
                   BEGIN SELECT RAISE(ABORT, 'injected'); END"""
            )
        try:
            post(NAS_CLEAR, dict(key, expected_version=2), expected=503)
            assert snapshot(db) == before_clear
        finally:
            with db:
                db.execute("DROP TRIGGER fail_nas_clear_audit")
        post(NAS_CLEAR, dict(key, expected_version=1), expected=409)
        assert post(NAS_CLEAR, dict(key, expected_version=2)) == {"cleared": True}
        assert post(NAS_GET, key, token=m3.VIEWER) == {"override": None}
        post(NAS_CLEAR, dict(key, expected_version=2), expected=409)

        # Admission falls back to global device_policies VLAN 10.
        grant_fallback = m1.authenticate(root, db, ip, "TLS1.3", expected_vlan=10)
        test.private.append(grant_fallback)

        # Re-creating an override advances monotonically past history (version 3).
        assert post(NAS_SET, dict(key, expected_version=0, vlan=150)) == {
            "vlan": 150,
            "policy_version": 3,
        }
        grant_v3 = m1.authenticate(root, db, ip, "TLS1.3", expected_vlan=150)
        test.private.append(grant_v3)

        # Roll back the active override (150 v3) to revision 1 (VLAN 120). The restored
        # VLAN is recorded as fresh revision 4, so the revision 3 grant cannot replay.
        rollback = dict(key, expected_version=3, restore_version=1)
        for token in (test.unknown, m3.DISABLED, m3.VIEWER):
            post(NAS_ROLLBACK, rollback, token=token, expected=403)
        for bad in (
            dict(key, expected_version=3),
            dict(key, expected_version=3, restore_version=0),
            dict(key, expected_version=3, restore_version=-1),
            dict(key, expected_version=-1, restore_version=1),
            dict(key, expected_version=3, restore_version=3),
            dict(key, expected_version=3, restore_version=4),
            dict(rollback, vlan=120),
            dict(nas_id="bad nas", device=m3.DEVICE, expected_version=3, restore_version=1),
        ):
            post(NAS_ROLLBACK, bad, expected=400)
        post(NAS_ROLLBACK, dict(key, expected_version=2, restore_version=1), expected=409)
        post(NAS_ROLLBACK, dict(key, expected_version=0, restore_version=1), expected=409)
        post(NAS_ROLLBACK, dict(nas_id="missing", device=m3.DEVICE, expected_version=0, restore_version=1),
             expected=409)
        post(NAS_ROLLBACK, dict(nas_id="branch-b", device=m3.DEVICE, expected_version=0, restore_version=1),
             expected=409)
        before_rollback = snapshot(db)
        with db:
            db.execute(
                """CREATE TRIGGER fail_nas_rollback_audit BEFORE INSERT ON audit_logs
                   WHEN NEW.action='nas_policy_rolled_back'
                   BEGIN SELECT RAISE(ABORT, 'injected'); END"""
            )
        try:
            post(NAS_ROLLBACK, rollback, expected=503)
            assert snapshot(db) == before_rollback
        finally:
            with db:
                db.execute("DROP TRIGGER fail_nas_rollback_audit")
        assert post(NAS_ROLLBACK, rollback) == {"vlan": 120, "policy_version": 4}
        assert post(NAS_GET, key, token=m3.VIEWER) == {
            "override": {"vlan": 120, "policy_version": 4}
        }
        assert db.execute(
            "SELECT target_id, reason FROM audit_logs WHERE action='nas_policy_rolled_back'"
        ).fetchall() == [(f"lab:{m3.DEVICE}", "version=4,restored_from=1,vlan=120")]
        grant_v4 = m1.authenticate(root, db, ip, "TLS1.3", expected_vlan=120)
        test.private.append(grant_v4)
        post(NAS_ROLLBACK, rollback, expected=409)

        # After a clear, expected_version 0 re-creates the override from a recorded
        # revision, advancing monotonically past the cleared history (revision 5).
        assert post(NAS_CLEAR, dict(key, expected_version=4)) == {"cleared": True}
        grant_cleared = m1.authenticate(root, db, ip, "TLS1.3", expected_vlan=10)
        test.private.append(grant_cleared)
        post(NAS_ROLLBACK, dict(key, expected_version=4, restore_version=3), expected=409)
        post(NAS_ROLLBACK, dict(key, expected_version=0, restore_version=9), expected=409)
        assert post(NAS_ROLLBACK, dict(key, expected_version=0, restore_version=3)) == {
            "vlan": 150,
            "policy_version": 5,
        }
        grant_v5 = m1.authenticate(root, db, ip, "TLS1.3", expected_vlan=150)
        test.private.append(grant_v5)

        # NAS-scoped HTTPS audit search separates overlapping branch IPv4/IPv6 space.
        cert_id = db.execute("SELECT id FROM certificates WHERE device_id=? LIMIT 1", (m3.DEVICE,)).fetchone()[0]
        v4_bytes = ipaddress.IPv4Address(m2.V4_HOST).packed
        v6_bytes = ipaddress.IPv6Address(m2.FIRST).packed
        with db:
            trace_b = db.execute(
                """INSERT INTO auth_traces(nas_id,family,identifier,decision,eap,framed_count,
                       tls_version,tls_group,mode,transport)
                   VALUES ('branch-b',?,77,'accept',1,0,'TLS1.3','X25519','preferred','udp')""",
                (family,),
            ).lastrowid
            db.execute(
                """INSERT INTO grants(id,nas_id,cert_id,trace_id,policy_version,vlan_id,issued_at)
                   VALUES ('grant-branch-b','branch-b',?,?,1,20,unixepoch())""",
                (cert_id, str(trace_b)),
            )
            db.execute(
                "INSERT INTO session_addresses VALUES ('grant-branch-b',4,?,32,'acct',100,100,NULL)",
                (v4_bytes,),
            )
            db.execute(
                "INSERT INTO session_addresses VALUES ('grant-branch-b',6,?,128,'acct',100,100,NULL)",
                (v6_bytes,),
            )

        for address in (m2.V4_HOST, m2.FIRST):
            both = post(management.SEARCH, dict(address=address, limit=10), token=m3.VIEWER)
            assert {row["nas_id"] for row in both} == {"lab", "branch-b"}
            only_lab = post(
                management.SEARCH,
                dict(address=address, limit=10, nas_id="lab"),
                token=m3.VIEWER,
            )
            assert len(only_lab) == 1 and only_lab[0]["nas_id"] == "lab" and only_lab[0]["vlan"] == 120
            only_b = post(
                management.SEARCH,
                dict(address=address, limit=10, nas_id="branch-b"),
                token=m3.VIEWER,
            )
            assert len(only_b) == 1 and only_b[0]["nas_id"] == "branch-b" and only_b[0]["vlan"] == 20
        post(
            management.SEARCH,
            dict(address=m2.V4_HOST, limit=10, nas_id="bad nas"),
            token=m3.VIEWER,
            expected=400,
        )

        # Remote read-only listing of per-NAS overrides and their revision history.
        # The HTTPS exercise left VLAN 150 at version 5 on NAS "lab".
        def states(listing):
            return [(h["nas_id"], h["policy_version"], h["vlan"], h["state"])
                    for h in listing["history"]]

        for token in (m3.ADMIN, m3.VIEWER):
            listing = post(NAS_LIST, dict(device=m3.DEVICE), token=token)
            assert listing["nas_filter"] is None, listing
            assert listing["truncated"] is False
            by_nas = {row["nas_id"]: row for row in listing["nas"]}
            assert set(by_nas) == {"lab", "branch-b"}, listing
            assert by_nas["lab"]["override"] == {"vlan": 150, "policy_version": 5}, listing
            assert by_nas["branch-b"]["override"] is None, listing
            assert set(by_nas["lab"]) == {"nas_id", "nas_enabled", "override"}
            lab_history = [row for row in states(listing) if row[0] == "lab"]
            assert lab_history == [
                ("lab", 5, 150, "active"), ("lab", 4, 120, "cleared"),
                ("lab", 3, 150, "superseded"), ("lab", 2, 125, "cleared"),
                ("lab", 1, 120, "superseded"),
            ], listing
            assert set(listing) == {"nas_filter", "nas", "truncated", "history",
                                    "history_offset", "history_truncated"}
            assert listing["history_offset"] == 0 and listing["history_truncated"] is False
        for token in (test.unknown, m3.DISABLED):
            post(NAS_LIST, dict(device=m3.DEVICE), token=token, expected=403)
        for bad in (
            {},
            [],
            dict(device=""),
            dict(device=m3.DEVICE, nas="bad nas"),
            dict(device=m3.DEVICE, nas=""),
            dict(device=m3.DEVICE, limit=0),
            dict(device=m3.DEVICE, limit=101),
            dict(device=m3.DEVICE, limit="5"),
            dict(device=m3.DEVICE, nas_id="lab"),
            dict(device=m3.DEVICE, extra=1),
        ):
            post(NAS_LIST, bad, token=m3.VIEWER, expected=400)

        # The NAS filter is a literal substring and never writes.
        filtered = post(NAS_LIST, dict(device=m3.DEVICE, nas="la"), token=m3.VIEWER)
        assert filtered["nas_filter"] == "la"
        assert [row["nas_id"] for row in filtered["nas"]] == ["lab"]
        assert {row[0] for row in states(filtered)} == {"lab"} and len(states(filtered)) == 5, filtered
        branch = post(NAS_LIST, dict(device=m3.DEVICE, nas="branch"), token=m3.VIEWER)
        assert branch["nas"] == [{"nas_id": "branch-b", "nas_enabled": True, "override": None}]
        assert branch["history"] == [], branch
        bounded = post(NAS_LIST, dict(device=m3.DEVICE, limit=2), token=m3.VIEWER)
        assert len(bounded["nas"]) == 2 and len(bounded["history"]) == 2, bounded
        assert bounded["truncated"] is False
        none = post(NAS_LIST, dict(device=m3.DEVICE, nas="nope"), token=m3.VIEWER)
        assert none["nas"] == [] and none["history"] == [] and none["truncated"] is False

        # History pages: skipping newer revisions reaches older ones without writes.
        everything = post(NAS_LIST, dict(device=m3.DEVICE), token=m3.VIEWER)["history"]
        assert len(everything) == 5, everything
        pages = []
        for offset in (0, 2, 4):
            page = post(NAS_LIST, dict(device=m3.DEVICE, limit=2, history_offset=offset),
                        token=m3.VIEWER)
            assert page["history_offset"] == offset, page
            assert page["history_truncated"] is (offset < 4), page
            pages += page["history"]
        assert pages == everything, (pages, everything)
        past_end = post(NAS_LIST, dict(device=m3.DEVICE, history_offset=5), token=m3.ADMIN)
        assert past_end["history"] == [] and past_end["history_truncated"] is False
        assert past_end["history_offset"] == 5 and len(past_end["nas"]) == 2, past_end
        explicit_zero = post(NAS_LIST, dict(device=m3.DEVICE, history_offset=0), token=m3.VIEWER)
        assert explicit_zero["history"] == everything
        for bad in (-1, "2", 1.5, True, 1000001, 4294967296):
            post(NAS_LIST, dict(device=m3.DEVICE, history_offset=bad), token=m3.VIEWER, expected=400)
        for token in (test.unknown, m3.DISABLED):
            post(NAS_LIST, dict(device=m3.DEVICE, history_offset=2), token=token, expected=403)

        # More than 100 registered NAS devices: the unfiltered list is truncated, and a
        # filter reaches a NAS beyond the first 100.
        with db:
            db.executemany("INSERT INTO nas_devices(id, enabled) VALUES (?, 1)",
                           [(f"site-{i:03d}",) for i in range(120)])
        listing = post(NAS_LIST, dict(device=m3.DEVICE), token=m3.VIEWER)
        assert listing["truncated"] is True and len(listing["nas"]) == 100
        assert "site-119" not in {row["nas_id"] for row in listing["nas"]}
        reached = post(NAS_LIST, dict(device=m3.DEVICE, nas="site-119"), token=m3.VIEWER)
        assert [row["nas_id"] for row in reached["nas"]] == ["site-119"]
        assert reached["truncated"] is False

        # Listing never writes.
        before_list = snapshot(db)
        post(NAS_LIST, dict(device=m3.DEVICE, nas="site"), token=m3.ADMIN)
        assert snapshot(db) == before_list
        with db:
            db.execute("DELETE FROM nas_devices WHERE id LIKE 'site-%'")
    print("NAS policy override and NAS-scoped HTTPS audit checks passed", ips)


def cli(binary, *args, token=None, ok=True, code=None):
    data = None if token is None else token.hex().encode() + b"\n"
    result = subprocess.run([binary, *map(str, args)], input=data, capture_output=True, timeout=10)
    output = result.stdout + result.stderr
    if token is not None:
        assert token.hex().encode() not in output
    if ok:
        assert result.returncode == 0, (args, result.returncode, result.stderr)
        return json.loads(result.stdout)
    assert result.returncode != 0 and not result.stdout, (args, result.stdout, result.stderr)
    if code is not None:
        assert result.returncode == code, (args, result.returncode, code)
    return result.stderr


def cli_checks(binary, root):
    """Local CLI for per-NAS overrides against the store left by the HTTPS exercise."""
    db_path = root / "test.db"
    device = m3.DEVICE

    def run(command, *args, token=m3.ADMIN, **options):
        return cli(binary, command, "--database", db_path, *args, token=token, **options)

    def overrides():
        with sqlite3.connect(db_path) as db:
            return db.execute(
                "SELECT nas_id, vlan_id, policy_version FROM nas_device_policies ORDER BY nas_id"
            ).fetchall()

    def audit(action):
        with sqlite3.connect(db_path) as db:
            return db.execute(
                "SELECT actor, target_id, reason FROM audit_logs WHERE action=? ORDER BY id", (action,)
            ).fetchall()

    # The HTTPS exercise left VLAN 150 at version 5 on NAS "lab".
    key = ("--nas", "lab", "--device", device)
    for token in (m3.ADMIN, m3.VIEWER):
        assert run("nas-policy-get", *key, token=token) == {
            "nas_id": "lab", "device": device, "override": {"vlan": 150, "policy_version": 5},
        }
    listing = run("nas-policy-list", "--device", device, token=m3.VIEWER)
    assert listing["device"] == device and listing["truncated"] is False
    by_nas = {row["nas_id"]: row for row in listing["nas"]}
    assert set(by_nas) == {"lab", "branch-b"}, listing
    assert by_nas["lab"]["override"] == {"vlan": 150, "policy_version": 5}
    assert by_nas["branch-b"]["override"] is None

    # Tokens are required and must come from redirected stdin.
    for command, args in (
        ("nas-policy-list", ("--device", device)),
        ("nas-policy-get", key),
        ("nas-policy-set", (*key, "--expected-version", "5", "--vlan", "160")),
        ("nas-policy-clear", (*key, "--expected-version", "5")),
        ("nas-policy-rollback", (*key, "--expected-version", "5", "--restore-version", "1")),
    ):
        cli(binary, command, "--database", db_path, *args, ok=False)
    for token in (m3.DISABLED, secrets.token_bytes(32)):
        run("nas-policy-get", *key, token=token, ok=False)
        run("nas-policy-list", "--device", device, token=token, ok=False)
        run("nas-policy-set", *key, "--expected-version", "5", "--vlan", "160", token=token, ok=False)
        run("nas-policy-clear", *key, "--expected-version", "5", token=token, ok=False)
        run("nas-policy-rollback", *key, "--expected-version", "5", "--restore-version", "1",
            token=token, ok=False)

    # Usage errors exit with status 2 without touching the store.
    before = overrides()
    for command, args in (
        ("nas-policy-get", ("--nas", "lab")),
        ("nas-policy-set", (*key, "--expected-version", "3")),
        ("nas-policy-set", (*key, "--expected-version", "3", "--vlan", "4095")),
        ("nas-policy-set", (*key, "--expected-version", "-1", "--vlan", "160")),
        ("nas-policy-set", (*key, "--expected-version", "3", "--vlan", "160", "--vlan", "161")),
        ("nas-policy-clear", (*key, "--expected-version", "0")),
        ("nas-policy-clear", (*key, "--expected-version", "3", "--unknown", "x")),
        ("nas-policy-rollback", (*key, "--expected-version", "5")),
        ("nas-policy-rollback", (*key, "--expected-version", "5", "--restore-version", "0")),
        ("nas-policy-rollback", (*key, "--expected-version", "-1", "--restore-version", "1")),
        ("nas-policy-rollback", (*key, "--restore-version", "1")),
    ):
        run(command, *args, ok=False, code=2)
    assert overrides() == before

    # Viewers can read but cannot change overrides.
    run("nas-policy-set", *key, "--expected-version", "5", "--vlan", "160", token=m3.VIEWER, ok=False)
    run("nas-policy-clear", *key, "--expected-version", "5", token=m3.VIEWER, ok=False)
    run("nas-policy-rollback", *key, "--expected-version", "5", "--restore-version", "1",
        token=m3.VIEWER, ok=False)
    assert overrides() == before

    # Stale versions, unknown NASes and duplicate creates conflict without writing.
    run("nas-policy-set", *key, "--expected-version", "2", "--vlan", "160", ok=False)
    # Rollback rejects the current revision, stale expected versions and unknown revisions.
    run("nas-policy-rollback", *key, "--expected-version", "5", "--restore-version", "5", ok=False)
    run("nas-policy-rollback", *key, "--expected-version", "4", "--restore-version", "1", ok=False)
    run("nas-policy-rollback", *key, "--expected-version", "0", "--restore-version", "1", ok=False)
    run("nas-policy-rollback", "--nas", "branch-b", "--device", device, "--expected-version", "0",
        "--restore-version", "1", ok=False)
    run("nas-policy-set", *key, "--expected-version", "0", "--vlan", "160", ok=False)
    run("nas-policy-clear", *key, "--expected-version", "2", ok=False)
    run("nas-policy-set", "--nas", "missing", "--device", device, "--expected-version", "0",
        "--vlan", "160", ok=False)
    run("nas-policy-set", "--nas", "bad nas", "--device", device, "--expected-version", "0",
        "--vlan", "160", ok=False)
    run("nas-policy-get", "--nas", "bad nas", "--device", device, ok=False)
    assert overrides() == before

    # Update on "lab", create an independent override on "branch-b".
    assert run("nas-policy-set", *key, "--expected-version", "5", "--vlan", "160") == {
        "nas_id": "lab", "device": device, "vlan": 160, "policy_version": 6,
    }
    assert run("nas-policy-set", "--nas", "branch-b", "--device", device, "--expected-version", "0",
               "--vlan", "220") == {
        "nas_id": "branch-b", "device": device, "vlan": 220, "policy_version": 1,
    }
    assert overrides() == [("branch-b", 220, 1), ("lab", 160, 6)]

    # Audit failure rolls back a CLI rollback; the retry restores revision 5 (VLAN 150)
    # under fresh revision 7 without touching branch-b.
    with sqlite3.connect(db_path) as db:
        db.execute(
            """CREATE TRIGGER fail_nas_rollback_audit BEFORE INSERT ON audit_logs
               WHEN NEW.action='nas_policy_rolled_back'
               BEGIN SELECT RAISE(ABORT, 'injected'); END"""
        )
    try:
        run("nas-policy-rollback", *key, "--expected-version", "6", "--restore-version", "5", ok=False)
        assert overrides() == [("branch-b", 220, 1), ("lab", 160, 6)]
    finally:
        with sqlite3.connect(db_path) as db:
            db.execute("DROP TRIGGER fail_nas_rollback_audit")
    assert run("nas-policy-rollback", *key, "--expected-version", "6", "--restore-version", "5") == {
        "nas_id": "lab", "device": device, "vlan": 150, "policy_version": 7, "restored_from": 5,
    }
    assert overrides() == [("branch-b", 220, 1), ("lab", 150, 7)]
    assert audit("nas_policy_rolled_back")[-1][1:] == (f"lab:{device}", "version=7,restored_from=5,vlan=150")

    # Audit failure rolls back a CLI clear; the retry clears only that NAS.
    with sqlite3.connect(db_path) as db:
        db.execute(
            """CREATE TRIGGER fail_nas_clear_audit BEFORE INSERT ON audit_logs
               WHEN NEW.action='nas_policy_cleared'
               BEGIN SELECT RAISE(ABORT, 'injected'); END"""
        )
    try:
        run("nas-policy-clear", *key, "--expected-version", "7", ok=False)
        assert overrides() == [("branch-b", 220, 1), ("lab", 150, 7)]
    finally:
        with sqlite3.connect(db_path) as db:
            db.execute("DROP TRIGGER fail_nas_clear_audit")
    assert run("nas-policy-clear", *key, "--expected-version", "7") == {
        "nas_id": "lab", "device": device, "cleared": True,
    }
    run("nas-policy-clear", *key, "--expected-version", "7", ok=False)
    assert run("nas-policy-get", *key, token=m3.VIEWER)["override"] is None

    # After the clear, rollback with expected version 0 restores revision 6 (VLAN 160).
    run("nas-policy-rollback", *key, "--expected-version", "7", "--restore-version", "6", ok=False)
    assert run("nas-policy-rollback", *key, "--expected-version", "0", "--restore-version", "6") == {
        "nas_id": "lab", "device": device, "vlan": 160, "policy_version": 8, "restored_from": 6,
    }
    assert overrides() == [("branch-b", 220, 1), ("lab", 160, 8)]

    # Re-creating advances monotonically past the cleared history.
    assert run("nas-policy-set", *key, "--expected-version", "8", "--vlan", "170")["policy_version"] == 9
    assert overrides() == [("branch-b", 220, 1), ("lab", 170, 9)]
    assert any(target == f"lab:{device}" for _, target, _ in audit("nas_policy_set"))
    assert any(target == f"lab:{device}" for _, target, _ in audit("nas_policy_cleared"))
    # Read-only inspection: NAS substring filter and immutable override history states
    # across set, update, rollback, clear and update (lab: 150 v5 superseded by 160 v6,
    # rolled back to 150 v7, cleared, restored as 160 v8, then updated to 170 v9).
    def states(listing):
        return [(h["nas_id"], h["policy_version"], h["vlan"], h["state"]) for h in listing["history"]]

    listing = run("nas-policy-list", "--device", device, token=m3.VIEWER)
    assert listing["nas_filter"] is None
    lab_history = [row for row in states(listing) if row[0] == "lab"]
    assert lab_history[:3] == [
        ("lab", 9, 170, "active"), ("lab", 8, 160, "superseded"), ("lab", 7, 150, "cleared"),
    ], listing
    assert ("branch-b", 1, 220, "active") in states(listing), listing
    filtered = run("nas-policy-list", "--device", device, "--nas", "branch", token=m3.VIEWER)
    assert filtered["nas_filter"] == "branch"
    assert [row["nas_id"] for row in filtered["nas"]] == ["branch-b"]
    assert states(filtered) == [("branch-b", 1, 220, "active")]
    none = run("nas-policy-list", "--device", device, "--nas", "nope", token=m3.VIEWER)
    assert none["nas"] == [] and none["history"] == [] and none["truncated"] is False
    run("nas-policy-list", "--device", device, "--nas", "bad nas", token=m3.VIEWER, ok=False)

    # More than 100 registered NAS devices: the unfiltered list is truncated, and a
    # filter reaches a NAS beyond the first 100.
    with sqlite3.connect(db_path) as db:
        db.executemany("INSERT INTO nas_devices(id, enabled) VALUES (?, 1)",
                       [(f"site-{i:03d}",) for i in range(120)])
    listing = run("nas-policy-list", "--device", device, token=m3.VIEWER)
    assert listing["truncated"] is True and len(listing["nas"]) == 100
    assert "site-119" not in {row["nas_id"] for row in listing["nas"]}
    reached = run("nas-policy-list", "--device", device, "--nas", "site-119", token=m3.VIEWER)
    assert [row["nas_id"] for row in reached["nas"]] == ["site-119"] and reached["truncated"] is False

    # More than 100 recorded revisions: --history-offset reaches the older ones,
    # and HTTPS rollback can restore a revision that only an older page lists.
    listing = run("nas-policy-list", "--device", device, token=m3.VIEWER)
    assert listing["history_offset"] == 0 and listing["history_truncated"] is False
    current = run("nas-policy-get", "--nas", "lab", "--device", device)["override"]
    version = current["policy_version"]
    for step in range(105):
        run("nas-policy-set", "--nas", "lab", "--device", device,
            "--expected-version", str(version), "--vlan", str(100 + step % 9))
        version += 1
    newest = run("nas-policy-list", "--device", device, token=m3.VIEWER)
    assert len(newest["history"]) == 100 and newest["history_truncated"] is True, newest
    assert not any(h["nas_id"] == "lab" and h["policy_version"] == 1 for h in newest["history"])
    older = run("nas-policy-list", "--device", device, "--history-offset", "100", token=m3.VIEWER)
    assert older["history_offset"] == 100 and older["history_truncated"] is False, older
    assert older["nas"] == newest["nas"]
    assert ("lab", 1, 120, "superseded") in states(older), older
    assert len(older["history"]) + len(newest["history"]) == 10 + 105, older
    lab_older = run("nas-policy-list", "--device", device, "--nas", "lab",
                    "--history-offset", "100", token=m3.VIEWER)
    assert {h["nas_id"] for h in lab_older["history"]} == {"lab"}
    for bad in ("-1", "abc", "", "1000001", "1.5"):
        run("nas-policy-list", "--device", device, "--history-offset", bad, token=m3.VIEWER,
            ok=False, code=1)
    run("nas-policy-list", "--device", device, "--history-offset", "100", "--history-offset", "1",
        token=m3.VIEWER, ok=False, code=2)

    # Listing and history inspection never write.
    with sqlite3.connect(db_path) as db:
        before = snapshot(db)
    run("nas-policy-list", "--device", device, "--nas", "site", token=m3.VIEWER)
    run("nas-policy-list", "--device", device, "--history-offset", "100", token=m3.VIEWER)
    with sqlite3.connect(db_path) as db:
        assert snapshot(db) == before
        db.execute("DELETE FROM nas_devices WHERE id LIKE 'site-%'")
    print("NAS policy CLI list, get, set, clear, rollback, role and audit-failure checks passed")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("binary", type=Path)
    args = parser.parse_args()
    binary = args.binary.resolve()
    for ips in m1.STACKS:
        with tempfile.TemporaryDirectory() as directory:
            exercise(binary, Path(directory), ips)
            cli_checks(binary, Path(directory))


if __name__ == "__main__":
    main()
