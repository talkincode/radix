"""End-to-end native provisioning, operator token rotation and expired-certificate recovery."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import tempfile

import enrollment
import m1
import m1_lab as lab


def run_cli(binary, args, stdin_bytes=b""):
    return subprocess.run(
        [binary, *args],
        input=stdin_bytes,
        capture_output=True,
        timeout=10,
    )


def must_cli(binary, args, stdin_bytes=b""):
    res = run_cli(binary, args, stdin_bytes)
    assert res.returncode == 0, (args, res.returncode, res.stderr.decode(errors="replace"))
    return res.stdout


def exercise(binary, root, ips):
    test = enrollment.Lab(binary, root, ips)
    lab.fixtures(root)
    m1.build_peer(root)
    ip = ips[0]
    first = enrollment.csr(root, "first")
    recovered = enrollment.csr(root, "recovered")
    blocked = enrollment.csr(root, "blocked")

    # Initialize the database via startup without any manual SQL inserts.
    with test.service():
        pass

    admin_token = must_cli(
        binary,
        ["local-operator-bootstrap", "--database", test.path, "--id", "host-admin"],
    )
    assert run_cli(
        binary,
        ["local-operator-bootstrap", "--database", test.path, "--id", "second-admin"],
    ).returncode == 1

    viewer_token = must_cli(
        binary,
        ["local-operator-create", "--database", test.path, "--id", "audit-viewer", "--role", "viewer"],
        admin_token,
    )
    rotated_viewer = must_cli(
        binary,
        ["local-operator-rotate", "--database", test.path, "--id", "audit-viewer"],
        admin_token,
    )
    assert rotated_viewer != viewer_token
    assert run_cli(
        binary,
        ["audit-search", "--database", test.path, "--address", "192.0.2.1", "--limit", "5"],
        viewer_token,
    ).returncode == 1
    assert run_cli(
        binary,
        ["audit-search", "--database", test.path, "--address", "192.0.2.1", "--limit", "5"],
        rotated_viewer,
    ).returncode == 0

    # Non-admin viewer cannot provision owners or devices.
    assert run_cli(
        binary,
        ["provision-user", "--database", test.path, "--id", "alice", "--username", "Alice"],
        rotated_viewer,
    ).returncode == 1
    owner = json.loads(must_cli(
        binary,
        ["provision-user", "--database", test.path, "--id", "alice", "--username", "Alice"],
        admin_token,
    ))
    assert owner == {
        "id": "alice",
        "username": "Alice",
        "status": "active",
        "kind": "employee",
        "department": None,
        "expires_at": None,
    }

    device_id = "native-laptop-a"
    device = json.loads(must_cli(
        binary,
        [
            "provision-device",
            "--database", test.path,
            "--id", device_id,
            "--user", "alice",
            "--vlan", "10",
            "--name", "Alice laptop",
            "--type", "Laptop",
        ],
        admin_token,
    ))
    assert device == {"id": device_id, "user_id": "alice", "vlan": 10, "policy_version": 1}

    # Provision a second device to prove revocation remains permanent across owner toggles,
    # and a third device holding only a naturally expired unrevoked certificate.
    revoked_id = "native-laptop-rev"
    expired_id = "native-laptop-exp"
    must_cli(
        binary,
        ["provision-device", "--database", test.path, "--id", revoked_id, "--user", "alice", "--vlan", "20"],
        admin_token,
    )
    must_cli(
        binary,
        ["provision-device", "--database", test.path, "--id", expired_id, "--user", "alice", "--vlan", "30"],
        admin_token,
    )

    with test.service() as db:
        invite1 = must_cli(
            binary,
            [
                "invite-device",
                "--database", test.path,
                "--device", device_id,
                "--csr-sha256", hashlib.sha256(first).hexdigest(),
                "--ttl-secs", "600",
            ],
            admin_token,
        ).removesuffix(b"\n")
        der1 = test.post(ip, invite1, first)
        cert1 = enrollment.install(root, "first", der1, "ca")
        m1.authenticate(root, db, ip, "TLS1.3", cert=cert1, expected_vlan=10)

        invite_rev = must_cli(
            binary,
            [
                "invite-device",
                "--database", test.path,
                "--device", revoked_id,
                "--csr-sha256", hashlib.sha256(blocked).hexdigest(),
                "--ttl-secs", "600",
            ],
            admin_token,
        ).removesuffix(b"\n")
        der_rev = test.post(ip, invite_rev, blocked)
        cert_rev = enrollment.install(root, "blocked", der_rev, "ca")
        m1.authenticate(root, db, ip, "TLS1.3", cert=cert_rev, expected_vlan=20)
        must_cli(
            binary,
            ["revoke-device", "--database", test.path, "--device", revoked_id, "--reason", "lost"],
            admin_token,
        )
        m1.authenticate(root, db, ip, "TLS1.3", cert=cert_rev, expected="reject_revoked")

        # Cannot use --allow-expired while cert1 is still valid.
        assert run_cli(
            binary,
            [
                "invite-device",
                "--database", test.path,
                "--device", device_id,
                "--csr-sha256", hashlib.sha256(recovered).hexdigest(),
                "--ttl-secs", "600",
                "--allow-expired",
            ],
            admin_token,
        ).returncode == 1

        # Seed a pinned, naturally expired, unrevoked certificate for expired_id.
        import ssl
        ca_id = hashlib.sha256(ssl.PEM_cert_to_DER_cert((root / "ca.pem").read_text())).hexdigest()
        exp_der = ssl.PEM_cert_to_DER_cert((root / "expired.pem").read_text())
        exp_pin = hashlib.sha256(exp_der).digest()
        with db:
            db.execute(
                "INSERT INTO certificates VALUES ('exp-old',?,X'04','alice',?,946684800,978307200)",
                (ca_id, expired_id),
            )
            db.execute("INSERT INTO certificate_fingerprints VALUES ('exp-old',?)", (exp_pin,))
        m1.authenticate(root, db, ip, "TLS1.3", cert="expired", expected="reject_expired")

        # Standard invitation expects mTLS renewal and fails without a valid certificate.
        normal_invite = must_cli(
            binary,
            [
                "invite-device",
                "--database", test.path,
                "--device", expired_id,
                "--csr-sha256", hashlib.sha256(recovered).hexdigest(),
                "--ttl-secs", "600",
            ],
            admin_token,
        ).removesuffix(b"\n")
        test.post(ip, normal_invite, recovered, expected=403)
        test.post(ip, normal_invite, recovered, renew=True, cert="expired", expected=None)

        # Viewer cannot issue recovery invitation; revoked device cannot recover.
        assert run_cli(
            binary,
            [
                "invite-device",
                "--database", test.path,
                "--device", expired_id,
                "--csr-sha256", hashlib.sha256(recovered).hexdigest(),
                "--ttl-secs", "600",
                "--allow-expired",
            ],
            rotated_viewer,
        ).returncode == 1
        assert run_cli(
            binary,
            [
                "invite-device",
                "--database", test.path,
                "--device", revoked_id,
                "--csr-sha256", hashlib.sha256(recovered).hexdigest(),
                "--ttl-secs", "600",
                "--allow-expired",
            ],
            admin_token,
        ).returncode == 1

        recovery_invite = must_cli(
            binary,
            [
                "invite-device",
                "--database", test.path,
                "--device", expired_id,
                "--csr-sha256", hashlib.sha256(recovered).hexdigest(),
                "--ttl-secs", "600",
                "--allow-expired",
            ],
            admin_token,
        ).removesuffix(b"\n")
        der2 = test.post(ip, recovery_invite, recovered)
        assert test.post(ip, recovery_invite, recovered) == der2
        cert2 = enrollment.install(root, "recovered", der2, "ca")
        m1.authenticate(root, db, ip, "TLS1.3", cert=cert2, expected_vlan=30)

        # Owner disable/enable controls admission without lifting device revocation.
        must_cli(
            binary,
            ["user-status", "--database", test.path, "--id", "alice", "--status", "disabled"],
            admin_token,
        )
        m1.authenticate(root, db, ip, "TLS1.3", cert=cert1, expected="reject_disabled")
        m1.authenticate(root, db, ip, "TLS1.3", cert=cert2, expected="reject_disabled")
        must_cli(
            binary,
            ["user-status", "--database", test.path, "--id", "alice", "--status", "active"],
            admin_token,
        )
        m1.authenticate(root, db, ip, "TLS1.3", cert=cert1, expected_vlan=10)
        m1.authenticate(root, db, ip, "TLS1.3", cert=cert2, expected_vlan=30)
        m1.authenticate(root, db, ip, "TLS1.3", cert=cert_rev, expected="reject_revoked")

    print("Native lifecycle provisioning and expired recovery passed", ips)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    args = parser.parse_args()
    if not __debug__:
        raise SystemExit("Assertions required")
    for ips in m1.STACKS:
        with tempfile.TemporaryDirectory() as directory:
            exercise(args.binary.resolve(), Path(directory), ips)
