"""A03, A08, A10 and M4. Manage per-NAS policy overrides and NAS-scoped audit over mTLS HTTPS."""
import argparse
import ipaddress
import json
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
    print("NAS policy override and NAS-scoped HTTPS audit checks passed", ips)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("binary", type=Path)
    args = parser.parse_args()
    binary = args.binary.resolve()
    for ips in m1.STACKS:
        with tempfile.TemporaryDirectory() as directory:
            exercise(binary, Path(directory), ips)


if __name__ == "__main__":
    main()
