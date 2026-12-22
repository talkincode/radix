"""Process-level UDP interop against either binary. Isolated loopback lab only."""
import argparse
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import select
import time
import signal
import socket
import sqlite3
import struct
import subprocess
import tempfile

KEY = secrets.token_hex(24).encode()
ZERO = bytes(16)
V4, V6 = "127.0.0.1", "::1"


def attr(kind, data):
    return bytes([kind, len(data) + 2]) + data


def request(acct=False, extra=b"", ma=None, seed=None):
    attrs = attr(32, b"lab") + attr(1, b"private-user")
    if acct:
        attrs += attr(40, struct.pack("!I", 1)) + attr(44, b"private-session")
    attrs += extra
    if ma is None:
        ma = not acct
    if ma:
        attrs += attr(80, ZERO)
    packet = struct.pack("!BBH", 4 if acct else 1, 42, 20 + len(attrs))
    packet += (ZERO if acct else seed or os.urandom(16)) + attrs
    if ma:
        packet = packet[:-16] + hmac.digest(KEY, packet, "md5")
    if acct:
        packet = packet[:4] + hashlib.md5(packet + KEY).digest() + packet[20:]
    return packet


def exchange(sock, port, packet, expected=None):
    sock.sendto(packet, (sock.getsockname()[0], port))
    sock.settimeout(0.22 if expected is None else 2)
    try:
        reply, source = sock.recvfrom(4096)
    except socket.timeout:
        if expected is None:
            return
        raise
    assert expected and source[1] == port
    assert struct.unpack("!BBH", reply[:4]) == (expected, packet[1], len(reply))
    unsigned = reply[:4] + packet[4:20] + reply[20:]
    assert hashlib.md5(unsigned + KEY).digest() == reply[4:20]
    if expected == 3:
        assert reply[20:22] == attr(80, ZERO)[:2]
        assert reply[22:38] == hmac.digest(KEY, unsigned[:22] + ZERO + unsigned[38:], "md5")
    return reply


def client(ip):
    s = socket.socket(socket.AF_INET6 if ":" in ip else socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((ip, 0))
    return s


def radclient(ip):
    host, family = ("[::1]", "-6") if ip == V6 else (ip, "-4")
    for port, cmd, args, expected in [
        (1812, "auth", 'User-Name = "lab"\nMessage-Authenticator = 0x00', "Access-Reject"),
        (1813, "acct", 'Acct-Status-Type = Start\nAcct-Session-Id = "fixture"', "Accounting-Response"),
    ]:
        run = subprocess.run(["radclient", family, "-x", "-r", "1", "-t", "2",
                              f"{host}:{port}", cmd, KEY.decode()],
                             input='NAS-Identifier = "lab"\n' + args + "\n", text=True,
                             capture_output=True, timeout=8)
        # radclient can exit 1 for an expected Access-Reject.
        report = run.stdout + run.stderr
        assert f"Received {expected}" in report and "Invalid" not in report, (family, cmd)
        assert run.returncode == 0 or (cmd == "auth" and run.returncode == 1)
        print(f"FreeRADIUS {family} {expected} verified")


def exercise(ip, db):
    proxy = attr(33, b"one") + attr(33, b"two")
    vsa = attr(26, struct.pack("!I", 14988) + attr(3, b"staff"))
    eap = attr(79, b"\x02\x17") + attr(79, b"\x00\x05\x01")
    access = request(extra=vsa + proxy + eap)
    addresses = (attr(95, socket.inet_pton(socket.AF_INET6, V6))
                 + attr(168, socket.inet_pton(socket.AF_INET6, "2001:db8::1"))
                 + attr(97, bytes([0, 64]) + bytes(8))
                 + attr(8, socket.inet_aton("192.0.2.1")))
    acct = request(True, addresses + proxy)

    def count():
        return db.execute("SELECT count(*) FROM auth_traces").fetchone()[0]

    before = count()
    with client(ip) as sock:
        first = exchange(sock, 1812, access, 3)
        assert first[38:] == proxy + attr(79, b"\x04\x17\x00\x04")
        assert first == exchange(sock, 1812, access + b"padding", 3)
        for bad in [access[:12], access[:-1], request(ma=False), request(extra=attr(80, ZERO)),
                    request(extra=attr(26, struct.pack("!I", 14988) + b"\x03\x01")),
                    access[:-1] + bytes([access[-1] ^ 1]), acct]:
            exchange(sock, 1812, bad)
        assert count() == before + 1
        exchange(sock, 1812, request(), 3)  # same ID, new request
        exchange(sock, 1813, access)
        exchange(sock, 1813, acct[:4] + ZERO + acct[20:])
        exchange(sock, 1813, request(True, attr(40, bytes(4))))
        assert count() == before + 2
        db.execute("""CREATE TRIGGER fail BEFORE INSERT ON auth_traces
                      BEGIN SELECT RAISE(ABORT,'injected'); END""")
        db.commit()
        exchange(sock, 1813, acct)
        assert count() == before + 2
        db.execute("DROP TRIGGER fail")
        db.commit()
        ack = exchange(sock, 1813, acct, 5)
        assert ack[20:] == proxy and exchange(sock, 1813, acct, 5) == ack
        assert count() == before + 3
        row = db.execute("""SELECT family,nas_id,acct_status,length(session_token),framed_count
                            FROM auth_traces ORDER BY id DESC LIMIT 1""").fetchone()
        assert row == (6 if ip == V6 else 4, "lab", 1, 32, 3)
        exchange(sock, 1813, request(True, ma=True), 5)
    assert db.execute("SELECT count(*) FROM grants").fetchone() == (0,)


def run(binary, root, ips, use_radclient):
    config = root / "radix.toml"
    database = root / "test.db"
    endpoints = [f"[{ip}]" if ":" in ip else ip for ip in ips]
    config.write_text(f'''database = "test.db"
auth_bind = {json.dumps([host + ":1812" for host in endpoints])}
acct_bind = {json.dumps([host + ":1813" for host in endpoints])}
[[nas]]
id = "lab"
enabled = true
endpoints = {json.dumps(ips)}
secret_env = "RADIX_TEST_SECRET"
[[nas]]
id = "disabled"
enabled = false
endpoints = ["127.0.0.2"]
secret_env = "ABSENT"
''')
    cmd = [binary, "--config", config]
    env = dict(os.environ, RADIX_TEST_SECRET=KEY.decode())
    if V4 in ips:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as busy:
            busy.bind((V4, 1813))
            failed = subprocess.run(cmd, env=env, capture_output=True, timeout=4)
            assert failed.returncode and b"bind_failed" in failed.stderr and b"ready" not in failed.stderr
    log_path = root / "service.log"
    with log_path.open("wb") as log:
        proc = subprocess.Popen(cmd, env=env, stderr=log)
    try:
        deadline = time.monotonic() + 5
        while b'"ready"' not in log_path.read_bytes():
            assert proc.poll() is None and time.monotonic() < deadline, log_path.read_text()
            time.sleep(0.02)
        db = sqlite3.connect(database)
        try:
            assert db.execute("PRAGMA user_version").fetchone() == (16,)
            assert db.execute("PRAGMA foreign_key_check").fetchall() == []
            for ip in ips:
                exercise(ip, db)
                if use_radclient:
                    radclient(ip)
            if V4 in ips:
                for ip in ("127.0.0.2", "127.0.0.3"):
                    with client(ip) as s:
                        s.sendto(request(), (V4, 1812))
                        assert not select.select([s], [], [], 0.25)[0]
        finally:
            db.close()
        proc.send_signal(signal.SIGINT if len(ips) == 2 else signal.SIGTERM)
        proc.wait(timeout=4)
        logs = log_path.read_bytes()
        assert proc.returncode == 0 and b'"stopped"' in logs
        assert b"retransmit" in logs and b"storage" in logs
        if V4 in ips:
            assert b"unknown_source" in logs and b"disabled" in logs
        for data in [logs, database.read_bytes()]:
            for sensitive in (KEY, b"private-user", b"private-session"):
                assert sensitive not in data
        print("M0 process checks passed", ips)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--radclient", action="store_true")
    args = parser.parse_args()
    if not __debug__:
        raise SystemExit("Assertions required")
    with tempfile.TemporaryDirectory() as path:
        for interfaces in [[V4], [V6], [V4, V6]]:
            run(args.binary.resolve(), Path(path), interfaces, args.radclient)
