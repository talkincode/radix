"""Isolated M1 fixtures shared by the Python and eapol_test clients."""
from contextlib import closing, contextmanager
import hashlib
import json
import os
import secrets
import select
import signal
import sqlite3
import ssl
import subprocess
import time

V4, V6 = "127.0.0.1", "::1"
PORT = 18120
KEY = secrets.token_hex(24).encode()
SERIAL_A = 1
_pipe = None


def pipe_request(family, data, accounting=False):
    """Exchange one datagram with the test binary on hosts without UDP."""
    assert _pipe is not None and family in (4, 6)
    kind = "acct" if accounting else ""
    _pipe.stdin.write(f"{kind}{family} {data.hex()}\n".encode("ascii"))
    _pipe.stdin.flush()
    if not select.select([_pipe.stdout], [], [], 5)[0]:
        raise TimeoutError("Test binary did not process datagram")
    line = _pipe.stdout.readline()
    if not line.endswith(b"\n"):
        raise RuntimeError("Test binary closed its output")
    return None if line == b"-\n" else bytes.fromhex(line.decode("ascii"))


def fixtures(root):
    """Generate a disposable CA and direct-issued P-256 certificates."""
    def openssl(*args):
        subprocess.run(["openssl", *args], cwd=root, capture_output=True,
                       check=True, timeout=10)

    def request(name, subject, *args):
        openssl("req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                "-nodes", "-subj", f"/CN={subject}", "-keyout", f"{name}.key", *args)

    # A second CA with the same name ensures an untrusted test peer can still
    # select a client certificate when sent the trusted issuer's name.
    for issuer in ("ca", "other"):
        request(issuer, "Radix Lab CA", "-x509", "-days", "3", "-out", f"{issuer}.pem",
                "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
                "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    common = "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
    (root / "server.ext").write_text(common + "extendedKeyUsage=serverAuth\n"
                                    "subjectAltName=DNS:radix.test\n")
    (root / "client.ext").write_text(common + "extendedKeyUsage=clientAuth\n")
    for name, serial in [("server", 10), ("a", SERIAL_A), ("b", 2),
                         ("mismatch", SERIAL_A), ("untrusted", SERIAL_A)]:
        issuer = "other" if name == "untrusted" else "ca"
        request(name, name, "-out", "leaf.csr")
        openssl("x509", "-req", "-in", "leaf.csr", "-CA", f"{issuer}.pem",
                "-CAkey", f"{issuer}.key", "-days", "2", "-set_serial", str(serial),
                "-extfile", "server.ext" if name == "server" else "client.ext",
                "-out", f"{name}.pem")

    # Explicit dates avoid a flaky sleep around a zero-day certificate.
    request("expired", "expired", "-out", "leaf.csr")
    (root / "index").touch()
    (root / "serial").write_text("04\n")
    (root / "expired.cnf").write_text("""[ca]
default_ca=lab
[lab]
certificate=ca.pem
private_key=ca.key
database=index
serial=serial
new_certs_dir=.
default_md=sha256
policy=client
[client]
commonName=supplied
""")
    openssl("ca", "-batch", "-notext", "-config", "expired.cnf", "-in", "leaf.csr",
            "-extfile", "client.ext", "-startdate", "20000101000000Z", "-enddate",
            "20010101000000Z", "-out", "expired.pem")


def enroll(root, db, name="a", vlan=10):
    """Register one synthetic client with an explicit policy."""
    def fingerprint(name):
        der = ssl.PEM_cert_to_DER_cert((root / f"{name}.pem").read_text())
        return hashlib.sha256(der).digest()

    serial = {"a": SERIAL_A, "b": 2}[name]
    with db:
        db.execute("INSERT INTO users VALUES (?,?,'active')", (name, "test-" + name))
        db.execute("INSERT INTO devices VALUES (?,?,'active')", (name, name))
        db.execute("""INSERT INTO certificates VALUES
                      (?,?,?,?,?,unixepoch()-60,unixepoch()+3600)""",
                   (name, fingerprint("ca").hex(), bytes([serial]), name, name))
        db.execute("INSERT INTO certificate_fingerprints VALUES (?,?)", (name, fingerprint(name)))
        db.execute("INSERT INTO device_policies VALUES (?,?,1)", (name, vlan))


@contextmanager
def server(binary, root, ips, mode="preferred", port=PORT, fragment_size=900, timeout_secs=30,
           separate_nas=False, crash=False, ca_file="ca.pem"):
    """Run Radix against the same database on each restart within this lab."""
    global _pipe
    pipe_mode = os.getenv("RADIX_TEST_PIPE") == "1"
    assert _pipe is None
    hosts = [f"[{ip}]" if ":" in ip else ip for ip in ips]
    config = root / "radix.toml"
    extra = ""
    if separate_nas:
        assert ips == [V4, V6]
        extra = f"""[[nas]]
id = "other"
enabled = true
endpoints = {json.dumps([V6])}
secret_env = "RADIX_TEST_SECRET"
"""
    config.write_text(f"""database = "test.db"
auth_bind = {json.dumps([f"{host}:{port}" for host in hosts])}
acct_bind = {json.dumps([f"{host}:{port+1}" for host in hosts])}
[[nas]]
id = "lab"
enabled = true
endpoints = {json.dumps([V4] if separate_nas else ips)}
secret_env = "RADIX_TEST_SECRET"
{extra}[eap_tls]
ca_file = "{ca_file}"
cert_file = "server.pem"
key_file = "server.key"
post_quantum = "{mode}"
fragment_size = {fragment_size}
timeout_secs = {timeout_secs}
""")
    log = root / "service.log"
    env = dict(os.environ, RADIX_TEST_SECRET=KEY.decode())
    stream = subprocess.PIPE if pipe_mode else None
    with log.open("wb") as out:
        proc = subprocess.Popen([binary, "--config", config], env=env, stderr=out,
                                stdin=stream, stdout=stream)
    try:
        if pipe_mode:
            _pipe = proc
        deadline = time.monotonic() + 8
        while b'"ready"' not in log.read_bytes():
            if proc.poll() is not None or time.monotonic() > deadline:
                raise RuntimeError("M1 lab server failed to become ready")
            time.sleep(0.02)
        with closing(sqlite3.connect(root / "test.db")) as db:
            db.execute("PRAGMA foreign_keys=ON")
            assert db.execute("PRAGMA user_version").fetchone() == (13,)
            yield db
            assert db.execute("PRAGMA foreign_key_check").fetchall() == []
        if crash:
            # Kill only this test's child, after the inspection connection is
            # closed. The next process must recover the committed WAL itself.
            proc.kill()
            assert proc.wait(timeout=5) == -signal.SIGKILL
        else:
            if pipe_mode:
                proc.stdin.close()
            else:
                proc.terminate()
            assert proc.wait(timeout=5) == 0
        logs = log.read_bytes()
        assert (b'"stopped"' in logs) == (not crash)
        assert KEY not in logs and b"PRIVATE KEY" not in logs
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        if pipe_mode:
            _pipe = None
            proc.stdin.close()
            proc.stdout.close()
