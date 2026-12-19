"""A08. Run via isolated-resolver.sh with two disposable Linux namespaces."""
import argparse
from contextlib import closing
import errno
import os
from pathlib import Path
import socket
import sqlite3
import sys
import time

import console
import enrollment
from lab_dns import LabDNS, LOOPBACK
import m1
import m1_lab as lab
import m3
import management


ROOT = Path("/run/radix-lab")
SERVER = {4: (socket.AF_INET, "192.0.2.1"), 6: (socket.AF_INET6, "2001:db8::1")}
CLIENT = {4: "192.0.2.2", 6: "2001:db8::2"}


def check_link(family, role):
    if {name for _, name in socket.if_nameindex()} != {"lo", role + "0"}:
        raise SystemExit("A disposable point-to-point link is required")
    af, address = SERVER[family]
    with socket.socket(af, socket.SOCK_DGRAM) as probe:
        probe.connect((address if role == "client" else CLIENT[family], 53))
        assert probe.getsockname()[0] == (CLIENT[family] if role == "client" else address)
    other = 6 if family == 4 else 4
    for af, fallback in (LOOPBACK[other], SERVER[other]):
        try:
            with socket.socket(af, socket.SOCK_DGRAM) as probe:
                probe.connect((fallback, 53))
        except OSError as exc:
            assert exc.errno in (errno.EAFNOSUPPORT, errno.ENETUNREACH, errno.EHOSTUNREACH,
                                 errno.EADDRNOTAVAIL)
        else:
            raise SystemExit(f"Unexpected route to {fallback} in {role} namespace")


def configure(service, family):
    address = SERVER[family][1]
    host = f"[{address}]" if family == 6 else address
    service.config.write_text(f"""database = "test.db"
auth_bind = ["{host}:{lab.PORT}"]
acct_bind = ["{host}:{lab.PORT + 1}"]
[[nas]]
id = "lab"
enabled = true
endpoints = ["{CLIENT[family]}"]
secret_env = "RADIX_TEST_SECRET"
[eap_tls]
ca_file = "ca.pem"
cert_file = "server.pem"
key_file = "server.key"
[enrollment]
bind = ["{host}:{enrollment.PORT}"]
issuer_file = "ca.pem"
issuer_key_file = "ca.key"
cert_file = "server.pem"
key_file = "server.key"
post_quantum = "required"
[management]
bind = ["{host}:{management.PORT}"]
ca_file = "other.pem"
cert_file = "server.pem"
key_file = "server.key"
post_quantum = "required"
[console]
origins = ["{console.ORIGIN}"]
""")


def respond(dns, udp, request, source):
    mode = (ROOT / "record").read_text()
    # Count and validate even the deliberately unanswered question. Keep
    # the socket open so the caller sees silence, not an ICMP rejection.
    dns.record = None if mode == "timeout" else int(mode) or None
    reply = dns.answer(request, addresses=SERVER, recursion_desired=True)
    (ROOT / "queries").write_text(str(dns.queries))
    if mode != "timeout":
        udp.sendto(reply, source)


def peer(binary, family):
    console.certificates(ROOT)
    af, address = SERVER[family]
    service = enrollment.Lab(binary, ROOT, [address])
    configure(service, family)
    dns = LabDNS(family, pipe=False)
    with socket.socket(af, socket.SOCK_DGRAM) as udp, service.process() as process:
        udp.bind((address, 53))
        udp.settimeout(0.2)
        (ROOT / "ready").touch()
        deadline = time.monotonic() + 90
        while not (ROOT / "done").exists():
            assert process.poll() is None and time.monotonic() < deadline
            try:
                request, source = udp.recvfrom(1024)
            except socket.timeout:
                continue
            assert source[0] == CLIENT[family]
            respond(dns, udp, request, source)
        assert dns.queries == int((ROOT / "expected").read_text())


class SystemResolver:
    def __init__(self, family):
        self.family = self.record = family
        self.queries = 0

    def __call__(self, name):
        assert name == "radix.test"
        af, address = SERVER[self.family]
        (ROOT / "record").write_text(str(self.record))
        self.queries += 1
        try:
            # The absolute name suppresses search suffixes. Require an actual
            # question at the peer, including for retries after negative data.
            answers = socket.getaddrinfo(name + ".", None, af, socket.SOCK_STREAM)
        finally:
            assert int((ROOT / "queries").read_text()) == self.queries
        assert [(item[0], item[4][0]) for item in answers] == [(af, address)]
        return answers[0][4][0]

    def interrupt(self, operation, snapshot):
        before = snapshot()
        for self.record in (0, 6 if self.family == 4 else 4, "timeout"):
            prior = self.queries
            try:
                operation()
            except socket.gaierror as error:
                if self.record == "timeout":
                    assert error.errno == socket.EAI_AGAIN
                else:
                    assert error.errno in (socket.EAI_NONAME, getattr(socket, "EAI_NODATA", None))
            else:
                raise AssertionError("Operation succeeded without a matching DNS record")
            assert self.queries == prior + 1
            assert snapshot() == before
        self.record = self.family


def console_revocation(root, db, address, resolve):
    viewer = console.Client(root, address, resolve=resolve)
    viewer.login(m3.VIEWER)
    _, result = viewer.post("/console/diagnostics", address=address, limit=1)
    assert "0 matching grants returned" in result and m3.DEVICE not in result
    fields = dict(device=m3.DEVICE, reason="retired")
    before = m3.snapshot(db)
    viewer.post("/console/enforcement/review", expect=403, **fields)
    viewer.apply("enforcement", "0" * 64, expect=403)
    assert m3.snapshot(db) == before

    admin = console.Client(root, address, resolve=resolve)
    admin.login(m3.ADMIN)
    confirmation, _ = admin.review("enforcement", **fields)
    issued = db.execute("SELECT cert_id FROM certificate_issuances ORDER BY cert_id").fetchall()
    assert len(issued) == 2 and m3.snapshot(db) == before

    # A failed lookup cannot consume a pending confirmation. Only a request
    # that reaches the server may commit it, and then only once.
    def apply():
        return admin.apply("enforcement", confirmation, expect=303)

    resolve.interrupt(apply, lambda: m3.snapshot(db))
    headers, _ = apply()
    assert headers["Location"] == f"/console/enforcement?device={m3.DEVICE}"
    _, page = admin.request(headers["Location"])
    assert "Revocation committed" in page and "Unknown" in page
    assert dict(db.execute("SELECT id,status FROM devices")) == {m3.DEVICE: "disabled", "b": "active"}
    assert db.execute("SELECT cert_id FROM revocation_outbox ORDER BY cert_id").fetchall() == issued
    expected = [(key, "owner", "retired") for (key,) in issued]
    assert db.execute("""SELECT cert_id,actor,reason FROM certificate_revocations
                         ORDER BY cert_id""").fetchall() == expected
    assert db.execute("""SELECT target_id,actor,reason FROM audit_logs
                         WHERE action='certificate_revoked' ORDER BY target_id""").fetchall() == expected
    assert db.execute("""SELECT target_id FROM audit_logs
                         WHERE action='device_disabled'""").fetchall() == [(m3.DEVICE,)]
    committed = m3.snapshot(db)
    admin.apply("enforcement", confirmation, expect=409)
    assert m3.snapshot(db) == committed
    return [confirmation.encode(), *(v.encode() for client in (viewer, admin)
                                     for v in (client.cookie.split("=", 1)[1], client.csrf))]


def exercise(binary, root, family, resolve):
    address = SERVER[family][1]
    issuer = enrollment.Lab(binary, root, [address], resolve=resolve)
    admin = management.Management(binary, root, [address], resolve=resolve)
    admin.log = issuer.log
    admin.mode = issuer.mode = "required"
    with closing(sqlite3.connect(issuer.path)) as db:
        db.execute("PRAGMA foreign_keys=ON")
        enrollment.provision(root, db)
        previous = None
        for name in ("first", "second"):
            request = enrollment.csr(root, name)
            token = issuer.invite(request)

            def issue(**options):
                return issuer.post(address, token, request, renew=previous is not None,
                                   cert=previous, groups=m1.BOTH, **options)

            resolve.interrupt(issue, lambda: enrollment.snapshot(db))
            issue(name="wrong.test", expected=None)
            leaf = issue()
            assert issue() == leaf
            previous = enrollment.install(root, name, leaf, "ca")
        assert db.execute("SELECT count(*) FROM certificate_issuances").fetchone() == (2,)

        def post(route, data, **options):
            return admin.post(address, route, data, groups=m1.BOTH, **options)

        key = dict(device=m3.DEVICE)
        change = dict(key, expected_version=1, vlan=30)
        post(management.GET, key, cert=None, expected=None)
        post(management.SET, change, token=m3.VIEWER, expected=403)
        assert post(management.GET, key, token=m3.VIEWER) == dict(vlan=10, policy_version=1)
        resolve.interrupt(lambda: post(management.SET, change), lambda: management.snapshot(db))
        assert post(management.SET, change) == dict(vlan=30, policy_version=2)
        undo = dict(key, expected_version=2, restore_version=1)
        resolve.interrupt(lambda: post(management.ROLLBACK, undo), lambda: management.snapshot(db))
        assert post(management.ROLLBACK, undo) == dict(vlan=10, policy_version=3)
        assert post(management.GET, key, token=m3.VIEWER) == dict(vlan=10, policy_version=3)
        assert post(management.SEARCH, dict(address=address, limit=1)) == []
        admin.private.extend(console_revocation(root, db, address, resolve))
        assert post(management.GET, dict(device="b"), token=m3.VIEWER) == dict(vlan=20, policy_version=1)
        assert not db.execute("PRAGMA foreign_key_check").fetchall()
    logs = issuer.log.read_bytes()
    assert all(value not in logs for value in issuer.private + admin.private)


def client(binary, family):
    deadline = time.monotonic() + 15
    while not (ROOT / "ready").exists():
        if time.monotonic() > deadline:
            raise TimeoutError("Resolver peer failed to become ready")
        time.sleep(0.05)
    resolve = SystemResolver(family)
    exercise(binary, ROOT, family, resolve)
    (ROOT / "expected").write_text(str(resolve.queries))
    (ROOT / "done").touch()
    print(f"IPv{family} system DNS across veth: {resolve.queries} single-family queries.")
    print("Missing records, wrong-family answers and DNS timeouts blocked writes. Recovery passed.")
    print("Console revocation committed once. B stayed active. Live enforcement unknown.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("family", type=int, choices=(4, 6))
    parser.add_argument("role", choices=("client", "peer"))
    args = parser.parse_args()
    if (not __debug__ or sys.platform != "linux" or os.geteuid() == 0
            or m1.PIPE or not enrollment.HYBRID or not ROOT.is_dir()):
        raise SystemExit("Run isolated-resolver.sh with Python linked to OpenSSL 3.5+")
    check_link(args.family, args.role)
    (peer if args.role == "peer" else client)(args.binary.resolve(), args.family)
    check_link(args.family, args.role)
