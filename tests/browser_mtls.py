"""A08. Run Chrome directly against the token console via isolated-resolver.sh."""
import argparse
from contextlib import closing
import json
import os
from pathlib import Path
import re
import sqlite3
import subprocess
import tempfile
import time

import console
import m1_lab as lab
import m3
import management
from resolver import CLIENT, ROOT, SERVER, check_link, wait_for


def peer(binary, family):
    console.certificates(ROOT)
    address = SERVER[family][1]
    host = f"[{address}]" if family == 6 else address
    service = management.Management(binary, ROOT, [address])
    service.config.write_text(f"""database = "test.db"
auth_bind = ["{host}:{lab.PORT}"]
acct_bind = ["{host}:{lab.PORT + 1}"]
[[nas]]
id = "lab"
enabled = true
endpoints = ["{CLIENT[family]}"]
secret_env = "RADIX_TEST_SECRET"
[management]
bind = ["{host}:{management.PORT}"]
ca_file = "other.pem"
cert_file = "server.pem"
key_file = "server.key"
post_quantum = "preferred"
[console]
origins = ["{console.ORIGIN}"]
""")
    with service.process() as process:
        (ROOT / "ready").touch()
        deadline = time.monotonic() + 120
        while not (ROOT / "done").exists():
            assert process.poll() is None and time.monotonic() < deadline
            time.sleep(0.1)


def provision(home, operator):
    # Use one disposable NSS database across Chrome's old and new Linux paths.
    store = home / ".pki/nssdb"
    store.mkdir(parents=True)
    current = home / ".local/share/pki/nssdb"
    current.parent.mkdir(parents=True)
    current.symlink_to(store, target_is_directory=True)
    database = "sql:" + str(store)

    def run(*args):
        subprocess.run(args, check=True, capture_output=True, timeout=10, cwd=home)

    run("certutil", "-N", "-d", database, "--empty-password")
    run("certutil", "-A", "-d", database, "-n", "server CA", "-t", "C,,",
        "-i", ROOT / "ca.pem")
    if operator:
        bundle = home / "operator.p12"
        run("openssl", "pkcs12", "-export", "-in", ROOT / "operator.pem", "-inkey",
            ROOT / "operator.key", "-certfile", ROOT / "other.pem", "-name", "operator",
            "-out", bundle, "-passout", "pass:")
        run("pk12util", "-i", bundle, "-d", database, "-W", "", "-K", "")
        bundle.unlink()


def visit(family, operator):
    address = SERVER[family][1]
    target = f"[{address}]" if family == 6 else address
    with tempfile.TemporaryDirectory(prefix="radix-browser-") as tmp:
        home = Path(tmp)
        provision(home, operator)
        # Use a static mapping for this test. DNS failures have their own runner.
        log = home / "network.json"
        result = subprocess.run([
            "google-chrome", "--headless", "--no-first-run", "--no-default-browser-check",
            "--disable-background-networking", "--no-proxy-server",
            f"--host-resolver-rules=MAP radix.test {target}, MAP * ~NOTFOUND",
            f"--user-data-dir={home / 'profile'}", f"--log-net-log={log}",
            "--dump-dom", console.ORIGIN + "/console/login",
        ], env={"HOME": tmp, "PATH": "/usr/bin:/bin"}, capture_output=True, timeout=30)
        # Headless builds can omit the error page from --dump-dom. Check
        # the TLS request itself in Chrome's private network log.
        trace = json.loads(log.read_bytes())
        types = trace["constants"]["logEventTypes"]
        requests = [e for e in trace["events"] if e["type"] == types["SSL_CLIENT_CERT_REQUESTED"]]
        assert requests, "Chrome did not receive a client certificate request"
        errors = sorted(set(re.findall(rb"ERR_[A-Z0-9_]+", result.stdout)))
        login = b'name="token"' in result.stdout
        if operator:
            assert result.returncode == 0 and login, (result.returncode, errors)
            console.field(result.stdout.decode(), "csrf")
        else:
            streams = {e["source"]["id"] for e in requests}
            failures = {e.get("params", {}).get("net_error") for e in trace["events"]
                        if e["source"]["id"] in streams}
            # TLS protocol error or rejected client authentication.
            assert not login and failures.intersection({-107, -110, -117}), (failures, errors)


def client(family):
    wait_for("ready")
    address = SERVER[family][1]
    with closing(sqlite3.connect(ROOT / "test.db")) as db:
        m3.enroll(ROOT, db)
        before = management.snapshot(db)
        visit(family, True)
        visit(family, False)
        visit(family, True)
        # Exercise token authorization independently of Chrome's TLS identity.
        console.Client(ROOT, address).login(m3.DISABLED, expect=403)
        viewer = console.Client(ROOT, address)
        viewer.login(m3.VIEWER)
        fields = dict(device=m3.DEVICE, reason="retired")
        viewer.post("/console/enforcement/review", expect=403, **fields)
        admin = console.Client(ROOT, address)
        admin.login(m3.ADMIN)
        admin.review("enforcement", **fields)
        assert management.snapshot(db) == before
        logs = (ROOT / "management.log").read_bytes()
        assert all(key.hex().encode() not in logs for key in (m3.ADMIN, m3.VIEWER, m3.DISABLED))
    (ROOT / "done").touch()
    print(f"IPv{family} Chrome mTLS passed. Missing certificate denied. Fresh profile recovered.")
    print("HTTPS token checks passed. Only the admin could review revocation. No changes applied.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("family", type=int, choices=(4, 6))
    parser.add_argument("role", choices=("client", "peer"))
    args = parser.parse_args()
    if not __debug__ or os.geteuid() == 0 or not ROOT.is_dir():
        raise SystemExit("Run isolated-resolver.sh with --browser on a disposable Linux runner")
    check_link(args.family, args.role)
    if args.role == "peer":
        peer(args.binary.resolve(), args.family)
    else:
        client(args.family)
    check_link(args.family, args.role)
