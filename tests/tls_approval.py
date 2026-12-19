"""A04, A07, A08, A12 and A13. Approve TLS changes, restart and restore a managed database."""
import argparse
from contextlib import ExitStack, closing, contextmanager, nullcontext
import hashlib
import json
import os
from pathlib import Path
import secrets
import sqlite3
import ssl
import subprocess
import tempfile
from unittest.mock import patch

import enrollment
import m1
import m1_lab as lab
import m2
import m3
import management
import radsec
import recovery


def handshake(root, stream, groups=m1.CLASSICAL):
    peer = radsec.Nas(root, stream, groups=groups)
    peer.run(peer.tls.do_handshake)
    return peer


def check_required(root, db, ips, connect, previous):
    if not m1.PIPE:
        traces = m1.count(db, "auth_traces")
        try:
            previous.send(m2.request(m2.INTERIM))
        except (ConnectionError, EOFError, ssl.SSLError):
            pass
        else:
            raise AssertionError("Pre-restart classical connection still usable")
        assert m1.count(db, "auth_traces") == traces
    for ip in ips:
        with connect(ip, denied=True) as stream:
            radsec.deny(root, stream, db)
        if enrollment.HYBRID:
            with connect(ip) as stream:
                peer = handshake(root, stream, m1.BOTH)
                m1.authenticate(root, db, ip, "TLS1.3", cert="b", expected_vlan=20,
                                send_fn=peer.send)
                peer.close()
                last = db.execute("""SELECT transport_tls_group,transport_mode
                                     FROM auth_traces ORDER BY id DESC LIMIT 1""").fetchone()
                assert last == (m1.HYBRID, "required")


def exercise(binary, root, ips):
    lab.fixtures(root)
    m1.build_peer(root)
    cli_env = dict(os.environ, RADIX_TEST_SECRET=lab.KEY.decode())
    config = radsec.write_config(root, ips, "disabled", mixed=False)
    base = config.read_text().replace('[eap_tls]\nca_file = "ca.pem"',
                                      '[eap_tls]\nca_file = "trust.pem"')
    trust = root / "trust.pem"
    original = (root / "ca.pem").read_bytes()
    overlap = original + (root / "other.pem").read_bytes()
    trust.write_bytes(overlap)
    binds = [f"[{ip}]:{enrollment.PORT}" if ":" in ip else f"{ip}:{enrollment.PORT}" for ip in ips]
    issuer = enrollment.Lab(binary, root, ips)
    issuer.config, issuer.log, issuer.mode = config, root / "service.log", "preferred"

    def stage(mode="disabled", signer="ca", managed=True):
        flag = "require_tls_approval = true\n" if managed else ""
        config.write_text(flag + base.replace('"disabled"', f'"{mode}"') + f"""
[enrollment]
bind = {json.dumps(binds)}
issuer_file = "{signer}.pem"
issuer_key_file = "{signer}.key"
cert_file = "server.pem"
key_file = "server.key"
""")

    def command(*args, token=m3.ADMIN, denied=False):
        result = subprocess.run([binary, args[0], "--config", config, *args[1:]],
                                input=token.hex().encode() + b"\n", env=cli_env,
                                capture_output=True, timeout=5)
        for secret in (lab.KEY, token.hex().encode(), b"PRIVATE KEY", b"BEGIN CERTIFICATE"):
            assert secret not in result.stdout + result.stderr
        if denied:
            assert result.returncode == 1 and not result.stdout, args[0]
            return
        assert result.returncode == 0, result.stderr
        return json.loads(result.stdout)

    def fingerprint(name):
        der = ssl.PEM_cert_to_DER_cert((root / f"{name}.pem").read_text())
        return hashlib.sha256(der).hexdigest()

    def review(version, approved, *, mode="disabled", signer="ca"):
        info = command("tls-review", token=m3.VIEWER)
        assert info == command("tls-review")
        assert (info["approved_version"], info["approved_sha256"]) == (version, approved)
        digest = info["candidate_sha256"]
        assert len(digest) == 64 and bytes.fromhex(digest).hex() == digest
        policy = info["policy"]
        canonical = json.dumps(policy, sort_keys=True, separators=(",", ":")).encode()
        assert hashlib.sha256(canonical).hexdigest() == digest
        assert policy["format"] == 1 and policy["management"] is None
        assert policy["radsec"]["mode"] == mode
        assert policy["issuing_ca_sha256"] == fingerprint(signer)
        expected = ["ca", "other"] if trust.read_bytes() == overlap else ["ca"]
        for service in ("eap_tls", "enrollment"):
            assert policy[service]["client_ca_sha256"] == list(map(fingerprint, expected))
        assert len(bytes.fromhex(policy["nas_pins_sha256"])) == 32
        return digest

    def approve(version, digest, *, denied=False, token=m3.ADMIN):
        reply = command("tls-approve", "--expected-version", str(version), "--sha256", digest,
                        token=token, denied=denied)
        if not denied:
            assert reply == dict(approved_version=version + 1, approved_sha256=digest,
                                 restart_required=True)

    def unavailable(reason=b"TLS approval required or does not match"):
        args = [binary, "--config", config]
        if m1.PIPE:
            args = [binary.parent / "examples/radsec_driver", "--config", config,
                    "--family", "6" if ips[0] == lab.V6 else "4"]
        result = subprocess.run(args, input=b"", capture_output=True, env=cli_env, timeout=5)
        assert result.returncode == 1 and reason in result.stderr, result.stderr
        assert b'"ready"' not in result.stderr and lab.KEY not in result.stderr

    @contextmanager
    def server(mode, version):
        # Keep the reviewed configuration intact when reusing the RadSec lab.
        driver = binary.parent / "examples/radsec_driver" if m1.PIPE else binary
        service = nullcontext() if m1.PIPE else radsec.service(binary, root, ips, mode)
        with patch.object(radsec, "write_config", return_value=config), service:
            def connect(ip, denied=False):
                return radsec.connection(driver, root, ips, mode, ip, denied=denied)

            if not m1.PIPE:
                ready, = [json.loads(line) for line in issuer.log.read_bytes().splitlines()
                          if b'"ready"' in line]
                assert ready["tls_approval_version"] == version
            yield connect

    stage()
    command("tls-review", denied=True)
    approve(0, "00" * 32, denied=True)
    unavailable(b"database unavailable or migration failed")
    assert not issuer.path.exists()
    bootstrap = binary.parent / "examples/packet_driver" if m1.PIPE else binary
    with lab.server(bootstrap, root, ips) as db:
        enrollment.provision(root, db)
        with db:
            db.execute("INSERT INTO local_operators VALUES ('former',?,'admin',0)",
                       (hashlib.sha256(m3.DISABLED).digest(),))

    stage()
    with closing(sqlite3.connect(issuer.path)) as db:
        unavailable()
        initial = review(0, None)
        for token in (m3.DISABLED, secrets.token_bytes(32)):
            command("tls-review", token=token, denied=True)
            approve(0, initial, token=token, denied=True)
        approve(0, initial, token=m3.VIEWER, denied=True)
        approve(0, "00" * 32, denied=True)
        stage("invalid")
        command("tls-review", denied=True)
        approve(0, initial, denied=True)
        stage()
        assert not m1.count(db, "tls_approvals")
        approve(0, initial)
        approve(1, initial, denied=True)
        stage(managed=False)
        unavailable()
        stage()
        # A new browser HTTPS listener and its relying-party binding require approval.
        original_config = config.read_text()
        browser_binds = [f"[{ip}]:20444" if ":" in ip else f"{ip}:20444" for ip in ips]
        origin = "https://radix.test:20444"
        browser_config = original_config + f"""
[console]
bind = {json.dumps(browser_binds)}
origins = [{json.dumps(origin)}]
cert_file = "server.pem"
key_file = "server.key"
rp_id = "radix.test"
"""
        config.write_text(browser_config)
        candidate = command("tls-review")
        assert candidate["candidate_sha256"] != initial
        assert candidate["policy"]["console"] == {
            "tls": {"mode": "preferred", "server_chain_sha256": [fingerprint("server")],
                    "client_ca_sha256": []}, "origins": [origin], "rp_id": "radix.test",
        }
        unavailable()
        config.write_text(browser_config.replace(origin, "https://radix.test:20445"))
        assert command("tls-review")["candidate_sha256"] != candidate["candidate_sha256"]
        config.write_text(browser_config.replace('rp_id = "radix.test"', 'rp_id = "elsewhere.test"'))
        command("tls-review", denied=True)
        stage()
        assert review(1, initial) == initial
        # A fresh review of modified files must not authorize the old digest.
        trust.write_bytes(original)
        unavailable()
        reduced = review(1, initial)
        assert reduced != initial
        # The removed root is now distinct from EAP and RadSec and can serve
        # as the management CA. Even a change to only that mode needs review.
        admin = management.Management(binary, root, ips)
        admin.config = config
        admin.configure("preferred")
        admin_digest = command("tls-review")["candidate_sha256"]
        assert admin_digest != reduced
        head, sep, tail = config.read_text().partition("[management]")
        config.write_text(head + sep + tail.replace('"preferred"', '"required"'))
        changed = command("tls-review")
        assert changed["policy"]["management"]["mode"] == "required"
        assert changed["candidate_sha256"] != admin_digest
        approve(1, admin_digest, denied=True)
        unavailable()
        trust.write_bytes(overlap)
        command("tls-review", denied=True)
        stage()
        approve(1, reduced, denied=True)
        # Neither a unilateral EAP mode change nor reassignment of a NAS pin
        # may replace the last approved profile or publish a new NAS snapshot.
        proposal = config.read_text()
        for changed in (proposal.replace('"preferred"', '"required"'),
                        proposal.replace('id = "lab"', 'id = "different"')):
            config.write_text(changed)
            unavailable()
            assert db.execute("SELECT id FROM nas_devices").fetchall() == [("lab",)]
        stage()

        # Keep the actual socket open on the client across the server restart.
        with ExitStack() as retained:
            with server("disabled", 1) as connect:
                first = enrollment.csr(root, "first")
                old = enrollment.install(root, "first",
                                         issuer.post(ips[0], issuer.invite(first), first), "ca")
                stream = retained.enter_context(connect(ips[0]))
                nas = handshake(root, stream)
                with patch.object(lab, "KEY", b"radsec"):
                    m1.authenticate(root, db, ips[0], "TLS1.3", cert=old, send_fn=nas.send)
                stage("required")
                strict = review(1, initial, mode="required")
                assert strict != initial
                approve(0, strict, denied=True)
                before = m3.snapshot(db)
                with db:
                    db.execute("""CREATE TRIGGER fail_tls AFTER INSERT ON audit_logs
                                  WHEN NEW.action='tls_approved'
                                  BEGIN SELECT RAISE(ABORT,'injected'); END""")
                approve(1, strict, denied=True)
                assert m3.snapshot(db) == before and review(1, initial, mode="required") == strict
                with db:
                    db.execute("DROP TRIGGER fail_tls")
                approve(1, strict)
                if m1.PIPE:
                    nas.close()
                    retained.close()
            stage()
            unavailable()
            stage("required")
            with server("required", 2) as connect, patch.object(lab, "KEY", b"radsec"):
                check_required(root, db, ips, connect, nas)
        print("TLS roles, audit rollback, retry and RadSec restart policy passed", ips)

        # The trust bundle stays fixed while the signing issuer changes.
        stage(signer="other")
        rotated = review(2, strict, signer="other")
        assert rotated != initial
        approve(2, rotated, token=m3.VIEWER, denied=True)
        approve(2, rotated)
        with server("disabled", 3) as connect:
            second = enrollment.csr(root, "second")
            der = issuer.post(ips[-1], issuer.invite(second), second, renew=True, cert=old)
            new = enrollment.install(root, "second", der, "other")
            assert db.execute("""SELECT count(DISTINCT issuer_id), count(DISTINCT user_id)
                                 FROM certificates WHERE device_id=?""",
                              (m3.DEVICE,)).fetchone() == (2, 1)
            with connect(ips[-1]) as stream, patch.object(lab, "KEY", b"radsec"):
                peer = handshake(root, stream)
                m1.authenticate(root, db, ips[-1], "TLS1.3", cert=new, send_fn=peer.send)
                peer.close()
            m3.revoke(binary, issuer.path, expected=2)

        stage()
        trust.write_bytes(original)
        retired = review(3, rotated)
        assert retired == reduced
        approve(3, retired)

        def verify_clients(active, version, expected_new):
            with server("disabled", version) as connect, patch.object(lab, "KEY", b"radsec"):
                for ip in ips:
                    with connect(ip) as stream:
                        peer = handshake(root, stream)
                        m1.authenticate(root, active, ip, "TLS1.3", cert=old, send_fn=peer.send,
                                        expected="reject_revoked")
                        m1.authenticate(root, active, ip, "TLS1.3", cert=new, send_fn=peer.send,
                                        expected=expected_new)
                        m1.authenticate(root, active, ip, "TLS1.3", cert="b", expected_vlan=20,
                                        send_fn=peer.send)
                        peer.close()

        verify_clients(db, 4, "reject_untrusted")
        # Both backups already contain the revocations. Only the final TLS
        # approval and its audit entry distinguish the current backup.
        stale, current = root / "before.db", root / "after.db"
        recovery.backup(db, stale)
        stage(signer="other")
        trust.write_bytes(overlap)
        assert review(4, retired, signer="other") == rotated
        approve(4, rotated)
        expected = recovery.checkpoint(db)
        recovery.backup(db, current)

    # The harness, not the service, knows which approval was last committed.
    target = root / "restored.db"
    assert not recovery.restore(stale, target, expected) and not target.exists()
    assert recovery.restore(current, target, expected)
    config.write_text(config.read_text().replace('database = "test.db"', 'database = "restored.db"'))
    with closing(sqlite3.connect(target)) as db:
        assert review(5, rotated, signer="other") == rotated
        verify_clients(db, 5, "reject_revoked")
        assert m1.count(db, "tls_approvals") == 5
        assert db.execute("""SELECT actor,target_id FROM audit_logs
                             WHERE action='tls_approved' ORDER BY id""").fetchall() == [
            ("owner", value) for value in (initial, strict, rotated, retired, rotated)]
        assert not db.execute("PRAGMA foreign_key_check").fetchall()
        print("Stale TLS approval backup rejected by harness and managed restart passed", ips)
        print("Approved issuer replacement, retirement, rollback and persistent revocation passed", ips)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--require-hybrid", action="store_true")
    args = parser.parse_args()
    if not __debug__:
        raise SystemExit("Assertions required")
    if not enrollment.HYBRID:
        if args.require_hybrid:
            raise SystemExit("Python with OpenSSL 3.5+ required for hybrid offers")
        print("GAP: Python OpenSSL lacks hybrid offers. Only classical refusal checked in required mode.")
    print("RadSec transport:", "TLS pipes (no TCP restart evidence)" if m1.PIPE else "loopback TCP")
    for stack in m1.STACKS:
        with tempfile.TemporaryDirectory() as directory:
            exercise(args.binary.resolve(), Path(directory).resolve(), stack)
