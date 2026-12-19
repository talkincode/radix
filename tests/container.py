"""M5 Linux Docker smoke test. Use a native static Linux build on a disposable runner."""
import argparse
from contextlib import closing
import gzip
import json
import os
from pathlib import Path
import secrets
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time

DOCKERFILE = Path(__file__).resolve().parents[1] / "deployment/container/Dockerfile"
SECRET = secrets.token_hex(32)
V4, V6 = "127.0.0.1", "::1"
ISOLATION = ("--pull=never", "--network=none", "--read-only", "--cap-drop=ALL",
             "--security-opt=no-new-privileges")


def docker(*args):
    # Only the runner's local Docker socket and a disposable NAS secret.
    with tempfile.TemporaryDirectory() as home:
        env = {"PATH": os.environ["PATH"], "HOME": home}
        if "--env" in args:
            env["RADIX_TEST_SECRET"] = SECRET
        result = subprocess.run(["docker", "--host=unix:///var/run/docker.sock", *args],
                                env=env, capture_output=True, text=True, timeout=90)
    assert SECRET not in result.stdout + result.stderr
    if result.returncode:
        raise RuntimeError(f"Docker {args[0]} failed: {result.stderr}")
    return result.stdout + result.stderr if args[0] == "logs" else result.stdout.strip()


def measure(image, root):
    assert docker("image", "inspect", "--format", "{{.Config.User}}", image) == "65532:65532"
    size = docker("image", "inspect", "--format", "{{.Size}}", image)
    arch = docker("image", "inspect", "--format", "{{.Architecture}}", image)
    archive = root / "image.tar"
    compressed = root / "image.tar.gz"
    docker("image", "save", "--output", archive, image)
    with archive.open("rb") as src, gzip.open(compressed, "wb") as dst:
        shutil.copyfileobj(src, dst)
    print(f"Linux {arch} image bytes {size}, gzipped Docker archive bytes {compressed.stat().st_size}")


def configure(path, nas, ips):
    hosts = [f"[{ip}]" if ip == V6 else ip for ip in ips]
    auth = [f"{host}:1812" for host in hosts]
    acct = [f"{host}:1813" for host in hosts]
    path.write_text(f'''database = "/var/lib/radix/radix.db"
auth_bind = {json.dumps(auth)}
acct_bind = {json.dumps(acct)}
[[nas]]
id = "{nas}"
enabled = true
endpoints = {json.dumps(ips)}
secret_env = "RADIX_TEST_SECRET"
''')
    return auth, acct


def service(image, root, uid, gid, nas, ips, *, failure=None):
    config = root / "radix.toml"
    auth, acct = configure(config, nas, ips)
    if failure == "invalid TOML":
        config.write_text("invalid = [")
    config.chmod(0o444)
    args = ["--user", f"{uid}:{gid}", "--env", "RADIX_TEST_SECRET",
            "--mount", f"type=bind,src={config},dst=/etc/radix/radix.toml,readonly",
            "--mount", f"type=bind,src={root / 'data'},dst=/var/lib/radix"]
    # Docker's isolated network may start with IPv6 disabled on loopback.
    # This sysctl applies exclusively inside the new network namespace.
    if Path("/proc/sys/net/ipv6/conf/all/disable_ipv6").exists():
        args.extend(["--sysctl", "net.ipv6.conf.all.disable_ipv6=0"])
    begin = time.monotonic()
    cid = docker("run", "--detach", *ISOLATION, *args, image)
    try:
        deadline = time.monotonic() + 12
        while time.monotonic() < deadline:
            state = json.loads(docker("inspect", "--format", "{{json .State}}", cid))
            logs = docker("logs", cid)
            if not state["Running"]:
                assert failure and state["ExitCode"] == 1 and failure in logs, logs
                assert '"ready"' not in logs
                return
            if '"ready"' in logs:
                break
            time.sleep(0.05)
        else:
            raise TimeoutError("Container did not report readiness or exit")
        assert failure is None, "Invalid configuration or data access reported ready"
        ready, = [json.loads(line) for line in logs.splitlines() if '"ready"' in line]
        assert ready["auth"] == auth and ready["acct"] == acct and not ready["eap_tls"]
        proc = Path("/proc") / str(state["Pid"])
        print(f"Ready on {ips} in {time.monotonic() - begin:.3f}s including Docker startup")
        try:
            for line in (proc / "status").read_text().splitlines():
                if line.startswith(("VmRSS:", "VmHWM:")):
                    print("Idle server", line)
            v6 = any(line.split()[0] == "0" * 31 + "1" and line.split()[-1] == "lo"
                     for line in (proc / "net/if_inet6").read_text().splitlines())
        except (FileNotFoundError, PermissionError):
            # If procfs hides the container PID, try the IPv6 bind directly.
            v6 = Path("/proc/sys/net/ipv6/conf/all/disable_ipv6").exists()
        docker("stop", "--time", "5", cid)
        assert docker("wait", cid) == "0"
        assert '"stopped"' in docker("logs", cid)
        return v6
    finally:
        docker("rm", "--force", cid)
        config.chmod(0o600)


def exercise(image, root):
    assert docker("run", "--rm", *ISOLATION, image, "--version").startswith("radix-server ")
    assert "offline self-check passed" in docker("run", "--rm", *ISOLATION, image, "--self-check")
    uid, gid = os.getuid() or 65532, os.getgid() or 65532
    data = root / "data"
    data.mkdir(mode=0o700)
    if os.getuid() == 0:
        os.chown(data, uid, gid)
    service(image, root, uid, gid, "bad", [V4], failure="invalid TOML")
    service(image, root, 65533 if uid != 65533 else 65532, gid, "denied", [V4],
            failure="database unavailable")
    assert not list(data.iterdir())
    v6 = service(image, root, uid, gid, "first", [V4])
    db = data / "radix.db"
    assert db.stat().st_uid == uid
    if v6:
        service(image, root, uid, gid, "second", [V6])
    else:
        print("GAP IPv6-only and dual-stack container binds require ::1 in the network namespace")
    ips = [V4, V6] if v6 else [V4]
    service(image, root, uid, gid, "last", ips)
    with closing(sqlite3.connect(db.as_uri() + "?mode=ro", uri=True)) as conn:
        assert conn.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
        assert not conn.execute("PRAGMA foreign_key_check").fetchall()
        rows = dict(conn.execute("SELECT id,enabled FROM nas_devices"))
        assert rows == ({"first": 0, "second": 0, "last": 1} if v6 else {"first": 0, "last": 1})
        assert [row[0] for row in conn.execute(
            "SELECT family FROM nas_endpoints WHERE enabled=1 ORDER BY family")] == (
                [4, 6] if v6 else [4])
    assert SECRET.encode() not in db.read_bytes()
    print("Container permissions, failed startup, SIGTERM and persistent NAS history passed")


def main(binary):
    if sys.platform != "linux" or not __debug__:
        raise SystemExit("Requires Linux and Python assertions")
    image = "radix-lab:" + secrets.token_hex(10)
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp).resolve()
        context = root / "context"
        context.mkdir()
        shutil.copyfile(DOCKERFILE, context / "Dockerfile")
        shutil.copyfile(binary.resolve(strict=True), context / "radix-server")
        (context / "radix-server").chmod(0o555)
        docker("build", "--network=none", "--pull=false", "--tag", image, context)
        try:
            measure(image, root)
            exercise(image, root)
        finally:
            docker("image", "rm", image)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    main(parser.parse_args().binary)
