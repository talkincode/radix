"""A03, A04, A06–A08, A10, A12–A13. Run via isolated-resolver.sh in disposable namespaces."""
import argparse
from contextlib import closing, contextmanager
from copy import copy
import errno
import hashlib
import json
import os
from pathlib import Path
import secrets
import select
import socket
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
from unittest.mock import patch
from urllib.parse import urlencode

import console
import diagnostics
import enrollment
import enforcement
import lab_disconnect
from lab_dns import LabDNS, LOOPBACK
import m1
import m1_lab as lab
import m2
import m3
import management
import operations
import radsec
import radsec_disconnect as control
import recovery
import udp_disconnect as udp_control


ROOT = Path("/run/radix-lab")
SERVER = {4: (socket.AF_INET, "192.0.2.1"), 6: (socket.AF_INET6, "2001:db8::1")}
CLIENT = {4: "192.0.2.2", 6: "2001:db8::2"}
PHASES = ("initial", "renewal", "retry", "recheck", "udp", "retired", "restored", "copy")
RECOVERED = "recovered.db"
CONTROL_PORT = 3799
PROFILE_NAME = "Lab desk"
PROFILE_TYPE = "Lab terminal"
RCODES = {"servfail": 2, "nxdomain": 3, "refused": 5}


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


def device_issuers(root):
    # Same subject, different keys. B, the NAS and the server keep their
    # original certificates while only A migrates from prior.pem to ca.pem.
    subprocess.run([
        "openssl", "req", "-new", "-x509", "-newkey", "ec", "-pkeyopt",
        "ec_paramgen_curve:P-256", "-nodes", "-days", "3", "-subj", "/CN=Radix Lab CA",
        "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign",
        "-keyout", "prior.key", "-out", "prior.pem",
    ], cwd=root, capture_output=True, check=True, timeout=10)
    (root / "overlap.pem").write_bytes((root / "prior.pem").read_bytes()
                                       + (root / "ca.pem").read_bytes())


def configure(service, family, phase):
    issuer = "prior" if phase == "initial" else "ca"
    trust = "ca.pem" if phase == "retired" else "overlap.pem"
    address = SERVER[family][1]
    host = f"[{address}]" if family == 6 else address
    client = f"[{CLIENT[family]}]" if family == 6 else CLIENT[family]
    leaf = ssl.PEM_cert_to_DER_cert((service.root / "a.pem").read_text())
    database = RECOVERED if phase == "copy" else "test.db"
    service.config.write_text(f"""database = "{database}"
auth_bind = ["{host}:{lab.PORT}"]
acct_bind = ["{host}:{lab.PORT + 1}"]
[[nas]]
id = "lab"
enabled = true
endpoints = ["{CLIENT[family]}"]
secret_env = "RADIX_TEST_SECRET"
radsec_fingerprint = "{hashlib.sha256(leaf).hexdigest()}"
[udp_disconnect]
nas = "lab"
nas_identifier = "lab"
bind = "{host}:0"
endpoint = "{client}:{CONTROL_PORT}"
[radsec]
bind = ["{host}:{radsec.PORT}"]
ca_file = "ca.pem"
cert_file = "server.pem"
key_file = "server.key"
post_quantum = "required"
[radsec_disconnect]
nas = "lab"
nas_identifier = "lab"
socket = "control.sock"
require_accounting_selectors = true
[eap_tls]
ca_file = "{trust}"
cert_file = "server.pem"
key_file = "server.key"
fragment_size = 300
post_quantum = "required"
[enrollment]
bind = ["{host}:{enrollment.PORT}"]
issuer_file = "{issuer}.pem"
issuer_key_file = "{issuer}.key"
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


def read_exact(stream, size):
    data = bytearray()
    while len(data) < size:
        chunk = stream.recv(size - len(data))
        if not chunk:
            raise EOFError("Incomplete DNS query")
        data.extend(chunk)
    return bytes(data)


def dns_answer(dns, request, record):
    dns.record = None if record == "timeout" or record in RCODES else int(record) or None
    reply = dns.answer(request, addresses=SERVER, recursion_desired=True)
    if record in RCODES:
        # Keep the question intact. Resolver errors can mask the wire RCODE.
        assert reply[6:12] == bytes(6) and reply[12:] == request[12:]
        return reply[:3] + bytes([RCODES[record]]) + reply[4:]
    return reply


def respond(dns, tcp_dns, udp, listener, request, source):
    mode = (ROOT / "record").read_text()
    # Count and validate even a deliberately unanswered question. Silence
    # must not trigger a TCP retry. Only a truncated response requests one.
    truncated = mode.startswith("tcp:")
    reply = dns_answer(dns, request, "0" if truncated else mode)
    counts = ROOT / "queries"
    if not truncated:
        counts.write_text(f"{dns.queries} {tcp_dns.queries}")
        if mode != "timeout":
            udp.sendto(reply, source)
        return

    # Set TC on a response containing only the original question.
    udp.sendto(reply[:2] + bytes([reply[2] | 0x02]) + reply[3:], source)
    stream, client = listener.accept()
    with stream:
        stream.settimeout(3)
        assert client[0] == source[0]
        size = int.from_bytes(read_exact(stream, 2), "big")
        assert size == len(request)
        repeated = read_exact(stream, size)
        assert repeated[2:] == request[2:]
        record = mode.removeprefix("tcp:")
        short = record == "short"
        answer = dns_answer(tcp_dns, repeated, tcp_dns.family if short else record)
        counts.write_text(f"{dns.queries} {tcp_dns.queries}")
        # Keep the full length prefix but close before the final address byte.
        frame = len(answer).to_bytes(2, "big") + answer
        stream.sendall(frame[:-1] if short else frame)


def run_operator(listener, service):
    # Only CLI stdin/stdout cross the private Unix socket. The CLI runs in
    # the server namespace and must send its UDP packet across the veth.
    channel, _ = listener.accept()
    with channel:
        result = subprocess.run(
            [service.binary, "disconnect-session", "--config", service.config, "--transport", "udp"],
            env=dict(os.environ, RADIX_TEST_SECRET=lab.KEY.decode("ascii")),
            stdin=channel, stdout=channel, stderr=subprocess.PIPE, timeout=10)
        assert result.returncode == 0 and not result.stderr


def peer(binary, family):
    console.certificates(ROOT)
    device_issuers(ROOT)
    # The two Python processes generate independent defaults. Exchange only
    # this run's NAS key inside the runner's private tmpfs before readiness.
    key = ROOT / "nas.key"
    key.touch(mode=0o600, exist_ok=False)
    key.write_bytes(lab.KEY)
    af, address = SERVER[family]
    service = enrollment.Lab(binary, ROOT, [address])
    dns = LabDNS(family, pipe=False)
    tcp_dns = LabDNS(family, pipe=False)
    with socket.socket(af, socket.SOCK_DGRAM) as udp, socket.socket(af, socket.SOCK_STREAM) as tcp, \
            socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
        listener.bind(str(ROOT / "operator.sock"))
        listener.listen(1)
        tcp.bind((address, 53))
        tcp.listen(1)
        tcp.settimeout(3)
        udp.bind((address, 53))
        udp.settimeout(0.2)
        deadline = time.monotonic() + 90
        for phase in PHASES:
            configure(service, family, phase)
            service.log = ROOT / f"{phase}.log"
            with service.process() as process:
                (ROOT / f"ready-{phase}").touch()
                while not (ROOT / f"done-{phase}").exists():
                    assert process.poll() is None and time.monotonic() < deadline
                    ready, _, _ = select.select([udp, listener], [], [], 0.2)
                    if listener in ready:
                        assert phase in ("recheck", "udp", "copy")
                        run_operator(listener, service)
                    if udp not in ready:
                        continue
                    request, source = udp.recvfrom(1024)
                    assert source[0] == CLIENT[family]
                    respond(dns, tcp_dns, udp, tcp, request, source)
        assert (ROOT / "expected").read_text() == f"{dns.queries} {tcp_dns.queries}"
        (ROOT / "finished").touch()


def wait_for(marker):
    deadline = time.monotonic() + 15
    while not (ROOT / marker).exists():
        if time.monotonic() > deadline:
            raise TimeoutError(f"Resolver peer failed to reach {marker}")
        time.sleep(0.05)


def restart(phase):
    previous = PHASES[PHASES.index(phase) - 1]
    (ROOT / f"done-{previous}").touch()
    wait_for(f"ready-{phase}")


class SystemResolver:
    def __init__(self, family):
        self.family = self.record = family
        self.queries = 0
        self.tcp_queries = 0
        self.timeouts = 0
        self.errors = {fault: {} for fault in (*RCODES, "short")}
        self.truncate = False

    def __call__(self, name):
        assert name == "radix.test"
        af, address = SERVER[self.family]
        prefix = "tcp:" if self.truncate else ""
        (ROOT / "record").write_text(prefix + str(self.record))
        if self.truncate:
            self.tcp_queries += 1
        self.queries += 1
        try:
            # The absolute name suppresses search suffixes. Require an actual
            # question at the peer, including for retries after negative data.
            answers = socket.getaddrinfo(name + ".", None, af, socket.SOCK_STREAM)
        finally:
            assert (ROOT / "queries").read_text() == f"{self.queries} {self.tcp_queries}"
        assert [(item[0], item[4][0]) for item in answers] == [(af, address)]
        return answers[0][4][0]

    def expect_failure(self, operation):
        prior = self.queries
        try:
            operation()
        except socket.gaierror as error:
            if self.record in self.errors:
                transport = "TCP" if self.truncate else "UDP"
                if self.record == "nxdomain":
                    allowed = (socket.EAI_NONAME,)
                elif self.record == "refused":
                    # Count the peer's refusal separately even when libc
                    # maps it to the same error as a name or server failure.
                    allowed = (socket.EAI_AGAIN, socket.EAI_NONAME, socket.EAI_FAIL)
                elif self.truncate:
                    # Linux can report a failed TCP retry as a negative lookup.
                    allowed = (socket.EAI_AGAIN, socket.EAI_NONAME)
                else:
                    assert self.record == "servfail"
                    allowed = (socket.EAI_AGAIN,)
                assert error.errno in allowed, (transport, self.record, error.errno)
                counts = self.errors[self.record].setdefault(transport, {})
                name = {socket.EAI_AGAIN: "EAI_AGAIN", socket.EAI_NONAME: "EAI_NONAME",
                        socket.EAI_FAIL: "EAI_FAIL"}[error.errno]
                counts[name] = counts.get(name, 0) + 1
            elif self.record == "timeout":
                assert error.errno == socket.EAI_AGAIN
                self.timeouts += 1
            else:
                assert error.errno in (socket.EAI_NONAME, getattr(socket, "EAI_NODATA", None))
        else:
            raise AssertionError("Operation succeeded without a matching DNS record")
        assert self.queries == prior + 1

    def truncated(self, operation):
        prior = self.tcp_queries
        self.truncate = True
        try:
            result = operation()
            assert self.tcp_queries == prior + 1
            return result
        finally:
            self.truncate = False

    def interrupt(self, operation, snapshot):
        before = snapshot()
        other = 6 if self.family == 4 else 4
        try:
            for self.record in (0, other, "timeout", *RCODES):
                self.expect_failure(operation)
                assert snapshot() == before
            for self.record in (0, other, *RCODES, "short"):
                self.truncated(lambda: self.expect_failure(operation))
                assert snapshot() == before
        finally:
            self.record = self.family

    @contextmanager
    def silence(self, probe=None):
        def reconnect():
            with radsec_socket(self):
                raise AssertionError("Unexpected reconnect during DNS loss")

        if probe is None:
            probe = reconnect
        self.record = "timeout"
        try:
            self.expect_failure(probe)
            count = self.queries
            yield
            assert self.queries == count
            self.expect_failure(probe)
        finally:
            self.record = self.family


def audit_window(admin, db, resolve):
    # Use the persisted UTC instant even if the test crosses a minute boundary.
    stamp, = db.execute("SELECT created_at FROM audit_logs WHERE action='device_disabled'").fetchone()

    def page(instant):
        minute = time.strftime("%Y-%m-%dT%H:%M", time.gmtime(instant))
        query = urlencode({"action": "device_disabled", "from": minute, "to": minute, "limit": 10})
        return admin.request("/console/audit?" + query)[1]

    assert m3.DEVICE not in page(stamp - 60)
    resolve.interrupt(lambda: page(stamp), lambda: m3.snapshot(db))
    assert m3.DEVICE in resolve.truncated(lambda: page(stamp))
    assert m3.DEVICE not in page(stamp + 60)


def check_profiles(db):
    assert db.execute("""SELECT device_id,display_name,device_type,profile_version
                         FROM device_profiles ORDER BY device_id""").fetchall() == [
        (device, PROFILE_NAME, PROFILE_TYPE, 1) for device in sorted((m3.DEVICE, "b"))]
    assert db.execute("""SELECT target_id,reason FROM audit_logs
                         WHERE action='device_profile_updated' ORDER BY target_id""").fetchall() == [
        (device, "version=1") for device in sorted((m3.DEVICE, "b"))]


def matching_profiles(db, resolve, viewer, admin):
    """Give two active devices identical labels without changing their grants."""
    route = "/console/devices/profile"
    before = recovery.checkpoint(db)
    change = dict(device=m3.DEVICE, name=PROFILE_NAME, kind=PROFILE_TYPE, version=0,
                  back=f"/console/devices?device={m3.DEVICE}")
    viewer.post(route, expect=403, **change)
    try:
        resolve.record = 6 if resolve.family == 4 else 4
        resolve.truncated(lambda: resolve.expect_failure(lambda: admin.post(route, expect=303, **change)))
    finally:
        resolve.record = resolve.family
    assert recovery.checkpoint(db) == before
    with console.injected_failure(db, "INSERT ON audit_logs", "WHEN NEW.action='device_profile_updated'"):
        resolve.truncated(lambda: admin.post(route, expect=503, **change))
    assert recovery.checkpoint(db) == before
    for device in (m3.DEVICE, "b"):
        form = dict(change, device=device, back=f"/console/devices?device={device}")
        headers, _ = resolve.truncated(lambda: admin.post(route, expect=303, **form))
        assert headers["Location"] == form["back"]
        admin.post(route, expect=409, **dict(form, name="Stale label"))
    check_profiles(db)


def review_device(client, device, reason):
    confirmation, page = client.review("enforcement", device=device, reason=reason)
    assert PROFILE_NAME in page and PROFILE_TYPE in page
    assert f'<code class="rx-code">{device}</code>' in page
    return confirmation


def check_device_status(admin, resolve, viewer, open_a):
    """Compare current checks with history even when both profiles look identical."""
    for token in (viewer, m3.ADMIN):
        client = console.Client(admin.root, SERVER[resolve.family][1], resolve=resolve)
        client.login(token)
        admin.private.extend((client.cookie.split("=", 1)[1].encode(), client.csrf.encode()))
        for device, state, valid, bindings, vlan in (
            (m3.DEVICE, "disabled", "0 / 2", open_a, 10),
            ("b", "expiring", "1 / 1", 1, 20),
        ):
            path = f"/console/devices?device={device}"
            _, page = resolve.truncated(lambda: client.request(path))
            assert PROFILE_NAME in page and PROFILE_TYPE in page
            assert f'<code class="rx-code">{device}</code>' in page
            assert f"<dt>Open bindings</dt><dd>{bindings}</dd>" in page
            assert ('action="/console/devices/profile"' in page) == (token == m3.ADMIN)
            current = page.split("data-current-device", 1)[1].split("</section>", 1)[0]
            assert f'data-device-state="{state}"' in current
            assert f"<span data-valid-count>{valid}</span>" in current
            assert "Online now" in current and "Unconfirmed" in current
            if device == m3.DEVICE and token == m3.ADMIN:
                guidance = ("Check the switch for any remaining sessions." if bindings
                            else "Leave access disabled.")
                assert guidance in current
            history = page.split("data-device-history", 1)[1].split("</section>", 1)[0]
            assert "Last successful authentication" in history and f"VLAN {vlan}" in history
            assert "Past results do not confirm current access or connectivity." in history
        client.post("/console/logout", expect=303)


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
    grants = db.execute("SELECT * FROM grants ORDER BY id").fetchall()
    matching_profiles(db, resolve, viewer, admin)
    assert db.execute("SELECT * FROM grants ORDER BY id").fetchall() == grants
    updated = m3.snapshot(db)
    assert updated[:2] == before[:2] and updated[3:] == before[3:]
    before = updated
    failed = review_device(admin, **fields)
    issued = db.execute("SELECT cert_id FROM certificate_issuances ORDER BY cert_id").fetchall()
    assert len(issued) == 2 and m3.snapshot(db) == before
    assert not db.execute("SELECT 1 FROM revocation_outbox").fetchone()

    # Distinguish a lookup that never reached HTTPS from a confirmed request
    # that reached the server but rolled back its second credential.
    def submit_first():
        return admin.apply("enforcement", failed, expect=503)

    try:
        resolve.record = 6 if resolve.family == 4 else 4
        resolve.truncated(lambda: resolve.expect_failure(submit_first))
    finally:
        resolve.record = resolve.family
    assert m3.snapshot(db) == before
    with console.injected_failure(db, "INSERT ON revocation_outbox",
                                  "WHEN (SELECT count(*) FROM revocation_outbox)=1"):
        resolve.truncated(submit_first)
        assert m3.snapshot(db) == before
    resolve.truncated(lambda: admin.apply("enforcement", failed, expect=409))
    assert m3.snapshot(db) == before
    confirmation = review_device(admin, **fields)
    assert confirmation != failed

    # A failed lookup cannot consume a pending confirmation. Only a request
    # that reaches the server may commit it, and then only once.
    def apply():
        return admin.apply("enforcement", confirmation, expect=303)

    resolve.interrupt(apply, lambda: m3.snapshot(db))
    headers, _ = resolve.truncated(apply)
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
    audit_window(admin, db, resolve)
    assert m3.snapshot(db) == committed
    print(f"IPv{resolve.family} Second outbox insert rolled back after DNS recovery. Fresh review committed once.")
    private = [failed.encode(), confirmation.encode(), PROFILE_NAME.encode(), PROFILE_TYPE.encode()]
    for client in (viewer, admin):
        private.extend((client.cookie.split("=", 1)[1].encode(), client.csrf.encode()))
    return private


@contextmanager
def radsec_socket(resolve, *, truncated=False):
    # Resolve on every connection. Never use the UDP peer as a fallback.
    host = resolve.truncated(lambda: resolve("radix.test")) if truncated else resolve("radix.test")
    with socket.create_connection((host, radsec.PORT), timeout=5) as wire, \
            patch.object(lab, "KEY", b"radsec"):
        assert wire.family == SERVER[resolve.family][0]
        assert wire.getsockname()[0] == CLIENT[resolve.family]
        wire.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        yield wire


@contextmanager
def radsec_link(resolve):
    with radsec_socket(resolve) as wire:
        yield wire.sendall, lambda: wire.recv(65536)


def radsec_timeout(admin, db, resolve, nas, slots, shared, history):
    # Withhold the response for A's second session. DNS cannot supply a replacement
    # connection before the deadline or during the following restart.
    config = admin.root / "enrollment.toml"
    held = slots.grants[control.HELD]
    before = m3.snapshot(db)
    with resolve.silence():
        with control.operator(admin.binary, config, control.HELD, held) as proc:
            prior = slots.observe(proc, control.HELD)
            enforcement.send(proc, prior)
            control.received_request(nas, slots, control.HELD, prior)
            control.expect_result(proc, "unknown")
        control.expect_closed(nas)
        assert m3.snapshot(db) == before
        restart("recheck")
        logs = map(json.loads, admin.log.read_text().splitlines())
        reasons = [entry["reason"] for entry in logs if entry["event"] == "radsec_closed"]
        assert reasons.count("radsec_disconnect_timeout") == 1
        admin.log = admin.root / "recheck.log"
        control.check_lost_stream(admin.binary, config, slots, prior)
        assert m3.snapshot(db) == before
        rows = [{k: v for k, v in event.items() if k != "nas_id"} for event in history]
        with operations.session(admin) as reader:
            assert reader.search(shared) == rows
    return prior, before


def check_bindings(db, udp_grant, inventory):
    expected = {("lab", session): grant for session, grant in inventory.items()}
    assert ("lab", m2.SESSION) not in expected
    expected["lab", m2.SESSION] = udp_grant
    enforcement.owners(db, expected, nas_key=radsec.NAS_SECRET)


def handover_reply(admin, db, original, successor, slots, udp_grant, address, session, fresh, code):
    """Deliver A's reply on its original stream only after B's Start commits elsewhere."""
    config = admin.root / "enrollment.toml"
    retired = slots.grants[session]
    with control.operator(admin.binary, config, session, retired, token=m3.VIEWER) as proc:
        control.expect_result(proc, "denied")
    with control.operator(admin.binary, config, session, retired) as proc:
        observed = slots.observe(proc, session)
        enforcement.send(proc, observed)
        request = control.received_request(original, slots, session, observed)
        # The peer decides before reuse. A NAK leaves A until the independent handover.
        reply = control.response_frame(request, code)
        if code == lab_disconnect.ACK:
            assert slots.grants.pop(session) == retired
        else:
            assert code == lab_disconnect.NAK and slots.grants[session] == retired
        slots.grants[session] = fresh
        control.account(successor, m2.START, session, fresh, (address,))
        check_bindings(db, udp_grant, slots.grants)
        m2.addresses(db, retired, address, expired=True)
        m2.addresses(db, fresh, address)
        changed = m3.snapshot(db)
        assert proc.poll() is None
        control.write(original, reply)
        control.expect_result(proc, "ack" if code == lab_disconnect.ACK else "nak")
    assert m3.snapshot(db) == changed
    with control.operator(admin.binary, config, session, retired) as proc:
        control.expect_result(proc, "ineligible")
    control.account(original, m2.STOP, session, retired)
    m2.addresses(db, fresh, address)
    control.account(successor, m2.INTERIM, session, fresh)
    check_bindings(db, udp_grant, slots.grants)


def radsec_outage(admin, peer_dir, db, resolve, cert, udp_grant, search):
    """Keep authenticated streams while new connections cannot resolve the server name."""
    family = resolve.family
    host = SERVER[family][1]
    shared = "192.0.2.30" if family == 4 else "2001:db8:30::1"
    slots = control.Inventory()
    config = admin.root / "enrollment.toml"

    def row(grant, vlan):
        event = diagnostics.event(db, grant, "lab", family, vlan, "TLS1.3")
        event.update(transport="radsec", tls_group=m1.HYBRID,
                     transport_tls_version="TLS1.3", transport_tls_group=m1.HYBRID)
        return event

    def connect(wire):
        nas = radsec.Nas(admin.root, (wire.sendall, lambda: wire.recv(65536)), groups=m1.BOTH)
        nas.run(nas.tls.do_handshake)
        assert nas.tls.version() == "TLSv1.3"
        return nas

    def authenticate(stream, name, **options):
        return m1.authenticate(peer_dir, db, host, "TLS1.3", cert=name, send_fn=stream.send,
                               mode="required", groups=m1.BOTH, **options)

    with patch.object(radsec, "NAS_SECRET", lab.KEY), radsec_socket(resolve) as wire:
        nas = connect(wire)
        a = authenticate(nas, cert)
        held = authenticate(nas, cert)
        b = authenticate(nas, "b", expected_vlan=20)
        admin.private.extend((a, held, b, shared.encode()))
        slots.grants = {control.PRIMARY: a, control.HELD: held, control.SIBLING: b}
        for session, grant in slots.grants.items():
            control.account(nas, m2.START, session, grant, (shared,))
        reused = "192.0.2.40" if family == 4 else "2001:db8:40::1"
        cases = ((m2.SESSION + b"-ack", lab_disconnect.ACK),
                 (m2.SESSION + b"-nak", lab_disconnect.NAK))
        retired = {session: authenticate(nas, cert) for session, _ in cases}
        admin.private.append(reused.encode())
        admin.private.extend(retired.values())
        for session, grant in retired.items():
            control.account(nas, m2.START, session, grant, (reused,))
        slots.grants.update(retired)
        old, pending, survivor = row(a, 10), row(held, 10), row(b, 20)
        old["policy_version"] = pending["policy_version"] = 3
        assert search(shared) == [survivor, pending, old]
        admin.private.extend(console_revocation(admin.root, db, host, resolve))
        old["revoked"] = pending["revoked"] = True
        assert search(shared) == [survivor, pending, old]
        committed = m3.snapshot(db)

        def attempt(token=m3.ADMIN):
            return control.operator(admin.binary, config, control.PRIMARY, a, token=token)

        with resolve.silence():
            with attempt(m3.VIEWER) as proc:
                control.expect_result(proc, "denied")
            control.check_no_request(wire)
            for code, outcome in ((lab_disconnect.NAK, "nak"), (lab_disconnect.ACK, "ack")):
                with attempt() as proc:
                    observed = slots.observe(proc, control.PRIMARY)
                    enforcement.send(proc, observed)
                    request = control.received_request(nas, slots, control.PRIMARY, observed)
                    if code == lab_disconnect.ACK:
                        assert slots.grants.pop(control.PRIMARY) == a
                    control.answer(nas, request, code)
                    control.expect_result(proc, outcome)
                control.account(nas, m2.INTERIM, control.SIBLING, b)
                assert m3.snapshot(db) == committed
            assert slots.grants == {control.HELD: held, control.SIBLING: b, **retired}
        assert m3.snapshot(db) == committed

        # Neither the ACK nor the independent inventory update closes accounting.
        check_device_status(admin, resolve, m3.VIEWER, open_a=5)
        assert search(shared, m3.ADMIN) == [survivor, pending, old]
        check_bindings(db, udp_grant, {**slots.grants, control.PRIMARY: a})
        control.account(nas, m2.STOP, control.PRIMARY, a)
        old["closed"] = True
        assert search(shared) == [survivor, pending, old]
        check_bindings(db, udp_grant, slots.grants)
        m2.addresses(db, a, shared, expired=True)
        m2.addresses(db, b, shared)
        authenticate(nas, cert, expected="reject_revoked")
        admin.private.append(authenticate(nas, "b", expected_vlan=20))
        with radsec_socket(resolve, truncated=True) as other:
            successor = connect(other)
            replacements = {session: authenticate(successor, "b", expected_vlan=20)
                            for session, _ in cases}
            admin.private.extend(replacements.values())
            originals = [dict(row(g, 10), policy_version=3, revoked=True)
                         for g in reversed(retired.values())]
            assert search(reused) == originals
            with resolve.silence(), operations.session(admin) as reader:
                for session, code in cases:
                    handover_reply(admin, db, nas, successor, slots, udp_grant, reused,
                                   session, replacements[session], code)
                    control.account(nas, m2.INTERIM, control.SIBLING, b)
                    control.check_no_request(wire, other)
                active = {session: row(g, 20) for session, g in replacements.items()}
                handovers = list(reversed(active.values()))
                handovers.extend(dict(event, closed=True) for event in originals)
                assert reader.search(reused) == [
                    {k: v for k, v in event.items() if k != "nas_id"} for event in handovers]
            successor.close()
        assert resolve.truncated(lambda: search(reused)) == handovers
        assert m3.snapshot(db)[:4] == committed[:4]

        history = [survivor, pending, old]
        prior, before = radsec_timeout(admin, db, resolve, nas, slots, shared, history)

    with patch.object(radsec, "NAS_SECRET", lab.KEY), radsec_socket(resolve, truncated=True) as wire:
        nas = connect(wire)
        control.account(nas, m2.INTERIM, control.SIBLING, b)
        control.account(nas, m2.INTERIM, control.HELD, held)
        control.check_lost_stream(admin.binary, config, slots, prior)
        control.check_no_request(wire)
        assert m3.snapshot(db) == before
        assert search(shared) == history
        check_bindings(db, udp_grant, slots.grants)
        assert search(reused, m3.ADMIN) == handovers
        for session, event in active.items():
            with control.operator(admin.binary, config, session, retired[session]) as proc:
                control.expect_result(proc, "ineligible")
            control.check_no_request(wire)
            control.account(nas, m2.STOP, session, retired[session])
            m2.addresses(db, replacements[session], reused)
            check_bindings(db, udp_grant, slots.grants)
            control.account(nas, m2.STOP, session, slots.grants.pop(session))
            event["closed"] = True
            check_bindings(db, udp_grant, slots.grants)
            assert search(reused) == handovers
        print(f"IPv{family} RadSec ACK and NAK after reuse preserved B through DNS loss and restart.")
        before = m3.snapshot(db)

        # The NAS now reports B before the replacement Start reaches Radix.
        fresh = authenticate(nas, "b", expected_vlan=20)
        admin.private.append(fresh)
        slots.grants[control.HELD] = fresh
        with control.operator(admin.binary, config, control.HELD, held) as proc:
            enforcement.send(proc, slots.observe(proc, control.HELD))
            control.expect_result(proc, "ineligible")
        control.check_no_request(wire)
        assert m3.snapshot(db) == before
        control.account(nas, m2.START, control.HELD, fresh, (shared,))
        pending["closed"] = True
        replacement = row(fresh, 20)
        history = [replacement, survivor, pending, old]
        assert slots.grants == {control.HELD: fresh, control.SIBLING: b}
        check_bindings(db, udp_grant, slots.grants)

        # Keep one local reader open across the late events while HTTPS cannot
        # resolve the name. Compare all four traces again after DNS recovers.
        rows = [{k: v for k, v in event.items() if k != "nas_id"} for event in history]
        with resolve.silence(lambda: search(shared)), operations.session(admin) as reader:
            with operations.session(admin, m3.ADMIN) as denied:
                denied.search(shared, denied=True)
            assert reader.search(shared) == rows
            for status in (m2.STOP, m2.START, m2.INTERIM):
                control.account(nas, status, control.HELD, held, (shared,))
                check_bindings(db, udp_grant, slots.grants)
                m2.addresses(db, held, shared, expired=True)
                for grant in (fresh, b):
                    m2.addresses(db, grant, shared)
                assert reader.search(shared) == rows
            with control.operator(admin.binary, config, control.HELD, held) as proc:
                control.expect_result(proc, "ineligible")
            control.check_no_request(wire)
        assert resolve.truncated(lambda: search(shared)) == history
        assert search(shared, m3.ADMIN) == history
        authenticate(nas, cert, expected="reject_revoked")
        assert m3.snapshot(db)[:4] == committed[:4]
        for session, event in ((control.HELD, replacement), (control.SIBLING, survivor)):
            grant = slots.grants.pop(session)
            control.account(nas, m2.STOP, session, grant)
            event["closed"] = True
            check_bindings(db, udp_grant, slots.grants)
            assert search(shared) == history
        nas.close()


def radsec_history(root, peer_dir, db, resolve, certs, udp_grant, search, private):
    family = resolve.family
    host = SERVER[family][1]
    # The opposite family exists only in accounting data, never as a route.
    reported = m2.FIRST if family == 4 else m2.V4_HOST
    session = m2.SESSION + b"-radsec"

    def connect(stream):
        nas = radsec.Nas(root, stream, groups=m1.BOTH)
        nas.run(nas.tls.do_handshake)
        assert nas.tls.version() == "TLSv1.3"
        return nas

    with radsec_link(resolve) as stream:
        nas = connect(stream)
        for cert in certs:
            m1.authenticate(peer_dir, db, host, "TLS1.3", cert=cert, send_fn=nas.send,
                            mode="required", groups=m1.BOTH, expected="reject_revoked")
        grant = m1.authenticate(peer_dir, db, host, "TLS1.3", cert="b", send_fn=nas.send,
                                mode="required", groups=m1.BOTH, expected_vlan=20)
        private.extend((grant, session))
        m2.acknowledge(nas.send, m2.request(m2.START, grant, session=session, addresses=(reported,)))
        nas.close()
    m2.owners(db, ("lab", udp_grant), ("lab", grant))
    row = diagnostics.event(db, grant, "lab", family, 20, "TLS1.3")
    row.update(transport="radsec", tls_group=m1.HYBRID,
               transport_tls_version="TLS1.3", transport_tls_group=m1.HYBRID)
    assert search(reported) == [row]

    def stop():
        with radsec_link(resolve) as stream:
            nas = connect(stream)
            m2.acknowledge(nas.send, m2.request(m2.STOP, grant, session=session))
            nas.close()

    resolve.interrupt(stop, lambda: db.execute("PRAGMA data_version").fetchone())
    m2.owners(db, ("lab", udp_grant), ("lab", grant))
    m2.addresses(db, grant, reported)
    assert search(reported, m3.ADMIN) == [row]
    resolve.truncated(stop)
    m2.owners(db, ("lab", udp_grant))
    m2.addresses(db, grant, reported, expired=True)
    row["closed"] = True
    assert search(reported) == [row]


@contextmanager
def restart_offline(admin, db, resolve):
    """Hold an uncommitted review for synthetic B across the trust change."""
    committed = m3.snapshot(db)
    client = console.Client(admin.root, SERVER[resolve.family][1], resolve=resolve)
    client.login(m3.ADMIN)
    fields = dict(device="b", reason="retired")
    pending = review_device(client, **fields)

    def protect_session(confirmation):
        admin.private.extend((client.cookie.split("=", 1)[1].encode(), client.csrf.encode(),
                              confirmation.encode()))

    protect_session(pending)

    def submit():
        return client.apply("enforcement", pending, expect=403)

    with resolve.silence(submit):
        assert m3.snapshot(db) == committed
        restart("retired")
        admin.log = admin.root / "retired.log"
        assert m3.snapshot(db) == committed
        yield
    assert m3.snapshot(db) == committed

    # The old session fails CSRF validation. A fresh session still cannot
    # consume its confirmation, even for the same administrator and device.
    resolve.truncated(submit)
    client.login(m3.ADMIN)
    client.apply("enforcement", pending, expect=409)
    fresh = review_device(client, **fields)
    assert fresh != pending
    protect_session(fresh)
    client.post("/console/logout", expect=303)
    assert m3.snapshot(db) == committed


@contextmanager
def udp_attempt(peer, grant, outcome, token=m3.ADMIN):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as channel:
        channel.settimeout(6)
        channel.connect(str(ROOT / "operator.sock"))
        with channel.makefile("wb") as writer, channel.makefile("rb") as reader:
            cli = SimpleNamespace(stdin=writer, stdout=reader)
            enforcement.send(cli, dict(token=token.hex(), device=m3.DEVICE, nas=udp_control.NAS,
                                       session=m2.SESSION.hex(), grant=grant.decode(),
                                       port=udp_control.PORT))
            yield cli
            assert enforcement.receive(cli) == dict(event="result", outcome=outcome,
                                                    enforcement="unknown"), outcome
            assert reader.read(1) == b""
        peer.expect_no_datagram()


def udp_outage(admin, db, family, send, shared, a, b):
    """Recheck the same UDP claim across DNS loss, daemon restart and session reuse."""
    af, server = SERVER[family]
    before = m3.snapshot(db)
    session = m2.SESSION
    with socket.socket(af, socket.SOCK_DGRAM) as wire:
        wire.bind((CLIENT[family], CONTROL_PORT))
        wire.settimeout(4)
        peer = udp_control.Peer(wire, server, {session: a})
        with udp_attempt(peer, a, "unknown") as cli:
            prior = peer.observe(cli, session)
            enforcement.send(cli, prior)
            delayed = peer.reply(session, code=lab_disconnect.NAK, hold=True)
        restart("udp")
        admin.log = admin.root / "udp.log"
        assert m3.snapshot(db) == before
        with udp_attempt(peer, a, "denied", m3.VIEWER):
            pass
        with udp_attempt(peer, a, "unknown") as cli:
            peer.observe(cli, session)
            enforcement.send(cli, prior)
        with udp_attempt(peer, a, "unknown") as cli:
            enforcement.send(cli, peer.observe(cli, session))
            peer.deliver_late(session, delayed)
        with udp_attempt(peer, a, "ack") as cli:
            enforcement.send(cli, peer.observe(cli, session))
            peer.reply(session, remove=False)
        assert peer.slots == {session: a} and m3.snapshot(db) == before
        enforcement.owners(db, {("lab", session): a})

        # Hold a genuine observation of A while B takes over the slot.
        # The final local read must catch the retried Start.
        with udp_attempt(peer, a, "ineligible") as cli:
            observed = peer.observe(cli, session)
            peer.slots[session] = b
            start = m2.request(m2.START, b, addresses=(shared,))
            m2.fail_write(db, send, start, "INSERT ON session_addresses")
            assert m3.snapshot(db) == before
            m2.acknowledge(send, start)
            enforcement.send(cli, observed)
        with udp_attempt(peer, a, "ineligible"):
            pass
        assert peer.slots == {session: b}
        enforcement.owners(db, {("lab", session): b})
        assert m3.snapshot(db)[:4] == before[:4]


def reject_profile_drift(db, root, target, expected):
    """Keep all revocation, account and trace records intact in each disposable copy."""
    check_profiles(db)
    for name, sql in (
        ("missing", "DELETE FROM device_profiles WHERE device_id=?"),
        ("name", "UPDATE device_profiles SET display_name=NULL WHERE device_id=?"),
        ("type", "UPDATE device_profiles SET device_type=NULL WHERE device_id=?"),
        ("revision", "UPDATE device_profiles SET profile_version=2 WHERE device_id=?"),
    ):
        candidate = root / f"profile-{name}.db"
        recovery.backup(db, candidate)
        with closing(sqlite3.connect(candidate)) as altered:
            with altered:
                assert altered.execute(sql, (m3.DEVICE,)).rowcount == 1
            assert altered.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
            assert not altered.execute("PRAGMA foreign_key_check").fetchall()
            assert recovery.bindings(altered) == recovery.bindings(db)
            assert recovery.trace_sequence(altered) == recovery.trace_sequence(db)
        assert not recovery.restore(candidate, target, expected) and not target.exists()


def rotate_pending_reader(admin, db, shared, rotated, prefix, rows):
    """Retire the original viewer between a request body and its newline."""
    replacement = secrets.token_bytes(32)
    admin.private.append(replacement.hex().encode())
    digests = (hashlib.sha256(replacement).digest(), hashlib.sha256(m3.VIEWER).digest())

    def update():
        result = db.execute("""UPDATE local_operators SET token_hash=?
                               WHERE id='reader' AND enabled=1 AND role='viewer' AND token_hash=?""",
                            digests)
        assert result.rowcount == 1

    def rotate():
        with db:
            update()

    before = recovery.checkpoint(db)
    stale = admin.root / "previous-viewer.db"
    recovery.backup(db, stale)
    with operations.session(admin) as reader, operations.session(admin, m3.ADMIN) as denied:
        error = denied.search(shared, denied=True)
        with db:
            update()
            assert reader.search(prefix) == rows
            db.rollback()
        assert recovery.checkpoint(db) == before
        with operations.session(admin, replacement) as early:
            assert early.search(shared, denied=True) == error
        assert reader.search(prefix, before_lf=rotate, denied=True) == error
        assert reader.search(rotated, denied=True) == error

    expected = recovery.checkpoint(db)
    latest = admin.root / "current-viewer.db"
    recovery.backup(db, latest)
    restored = copy(admin)
    restored.path = admin.root / "viewer-restore.db"
    assert not recovery.restore(stale, restored.path, expected) and not restored.path.exists()
    reject_profile_drift(db, admin.root, restored.path, expected)
    assert recovery.restore(latest, restored.path, expected)
    version = db.execute("PRAGMA data_version").fetchone()
    for service in (admin, restored):
        with operations.session(service) as retired, operations.session(service, replacement) as current:
            assert retired.search(shared, denied=True) == error
            assert current.search(shared) == current.search(prefix) == rows
            assert current.search(rotated) == rows[1:]
    with closing(sqlite3.connect(restored.path.as_uri() + "?mode=ro", uri=True)) as check:
        assert recovery.checkpoint(check) == expected
        check_profiles(check)
    assert db.execute("PRAGMA data_version").fetchone() == version
    assert recovery.checkpoint(db) == expected
    return replacement


@contextmanager
def boot_verified_copy(admin, db, resolve, probe):
    """Start only the verified copy while fresh management lookups fail."""
    root = admin.root
    expected = recovery.checkpoint(db)
    source, target = root / "latest.db", root / RECOVERED
    recovery.backup(db, source)
    # The earlier copy contains the new viewer but predates fresh EAP decisions.
    assert not recovery.restore(root / "viewer-restore.db", target, expected)
    assert not target.exists()
    assert recovery.restore(source, target, expected)
    with resolve.silence(probe):
        restart("copy")
        admin.log = root / "copy.log"
        with closing(sqlite3.connect(target.as_uri() + "?mode=rw", uri=True)) as recovered:
            assert recovery.checkpoint(recovered) == expected
            yield recovered
            assert not recovered.execute("PRAGMA foreign_key_check").fetchall()
    assert recovery.checkpoint(db) == expected


def session_history(root, db, resolve, post, certs, admin):
    private = admin.private
    family = resolve.family
    address = SERVER[family][1]
    shared, rotated, prefix = ((m2.V4_HOST, "192.0.2.11", "192.0.2.10/31") if family == 4
                               else (m2.FIRST, m2.ROTATED, m2.PREFIX))

    def search(value, token=m3.VIEWER, **options):
        return post(management.SEARCH, dict(address=value, limit=10), token=token, **options)

    # /run is mounted noexec. Build the peer in a private temporary directory
    # and link only the lab trust anchor and client credentials it needs.
    with tempfile.TemporaryDirectory() as tmp, m2.accounting(address, source=CLIENT[family]) as send:
        peer_dir = Path(tmp)
        assert m1.build_peer(peer_dir)
        (peer_dir / "ca.pem").symlink_to(root / "ca.pem")
        for cert in (*certs, "b"):
            for suffix in (".pem", ".key"):
                (peer_dir / (cert + suffix)).symlink_to(root / (cert + suffix))

        def authenticate(cert, *, database=db, **options):
            with m1.transport(address, source=CLIENT[family]) as transmit:
                return m1.authenticate(peer_dir, database, address, "TLS1.3", cert=cert,
                                       mode="required", groups=m1.BOTH, send_fn=transmit, **options)

        for invalid in (dict(name="wrong.test"), dict(cert="b")):
            with radsec_link(resolve) as stream:
                radsec.deny(root, stream, db, groups=m1.BOTH, **invalid)
        private.append(authenticate(certs[0]))
        a = authenticate(certs[-1])
        private.append(a)
        old = diagnostics.event(db, a, "lab", family, 10, "TLS1.3")
        old.update(policy_version=3, tls_group=m1.HYBRID)
        m2.acknowledge(send, m2.request(m2.START, a, addresses=(shared,)))
        m2.acknowledge(send, m2.request(m2.INTERIM, a, addresses=(rotated,)))
        enforcement.owners(db, {("lab", m2.SESSION): a})
        assert search(shared) == search(rotated) == [old]
        radsec_outage(admin, peer_dir, db, resolve, certs[-1], a, search)
        old["revoked"] = True
        assert search(shared) == [old]
        enforcement.owners(db, {("lab", m2.SESSION): a})
        for cert in certs:
            authenticate(cert, expected="reject_revoked")

        # Reuse the NAS session ID and address. A late report must neither
        # give B the rotated address nor close B's accounting binding.
        b = authenticate("b", expected_vlan=20)
        private.append(b)
        current = diagnostics.event(db, b, "lab", family, 20, "TLS1.3")
        current["tls_group"] = m1.HYBRID

        def late_reports():
            for status in (m2.START, m2.INTERIM, m2.STOP):
                m2.acknowledge(send, m2.request(status, a, addresses=(rotated,)))
                enforcement.owners(db, {("lab", m2.SESSION): b})
                m2.addresses(db, a, shared, rotated, expired=True)
                m2.addresses(db, b, shared)

        def handover():
            udp_outage(admin, db, family, send, shared, a, b)
            old["closed"] = True
            late_reports()
            # A new Access-Accept without a Start must not take over the
            # existing accounting session, even for the same device.
            before = m3.snapshot(db)
            slots = {("lab", m2.SESSION): b}
            fresh = enforcement.fresh_decisions(db, family, "lab", slots, certs, authenticate)
            private.append(fresh)
            assert fresh != b and m3.snapshot(db) == before

        # Flush a prefix query before restart and finish the frame only
        # after B takes over, A's late events arrive and both devices retry.
        private.extend((shared.encode(), rotated.encode(), prefix.encode()))
        with resolve.silence(lambda: search(shared)), operations.session(admin) as reader:
            with operations.session(admin, m3.ADMIN) as denied:
                denied.search(prefix, denied=True)
            assert reader.search(shared) == [{k: v for k, v in old.items() if k != "nas_id"}]
            pending = reader.search(prefix, before_lf=handover)
            rows = [{k: v for k, v in row.items() if k != "nas_id"} for row in (current, old)]
            assert pending == reader.search(shared) == rows
            assert reader.search(rotated) == rows[1:]
        assert resolve.truncated(lambda: search(shared)) == [current, old]
        print(f"IPv{family} pending MCP search matched HTTPS after UDP session reuse and fresh EAP.")
        late_reports()
        search(shared, m3.DISABLED, expected=403)
        resolve.interrupt(lambda: search(shared), lambda: db.execute("PRAGMA data_version").fetchone())
        assert resolve.truncated(lambda: search(shared)) == [current, old]
        for token in (m3.VIEWER, m3.ADMIN):
            assert search(shared, token) == search(prefix, token) == [current, old]
            assert search(rotated, token) == [old]
        radsec_history(root, peer_dir, db, resolve, certs, b, search, private)
        assert search(shared) == [current, old]

        # The UDP accounting session must outlive both changes to EAP trust.
        committed = m3.snapshot(db)

        def check_trust(reason):
            authenticate(certs[0], expected=reason)
            authenticate(certs[1], expected="reject_revoked")
            private.append(authenticate("b", expected_vlan=20))
            enforcement.owners(db, {("lab", m2.SESSION): b})
            m2.addresses(db, b, shared)
            assert m3.snapshot(db) == committed

        with restart_offline(admin, db, resolve):
            late_reports()
            check_trust("reject_untrusted")
            viewer = rotate_pending_reader(admin, db, shared, rotated, prefix, rows)

        def check_reader():
            version = db.execute("PRAGMA data_version").fetchone()
            resolve.truncated(lambda: search(prefix, m3.VIEWER, expected=403))
            assert resolve.truncated(lambda: search(prefix, viewer)) == [current, old]
            assert search(shared, viewer) == [current, old]
            assert search(rotated, viewer) == search(rotated, m3.ADMIN) == [old]
            assert db.execute("PRAGMA data_version").fetchone() == version
            assert m3.snapshot(db) == committed

        check_reader()
        restart("restored")
        admin.log = root / "restored.log"
        check_trust("reject_revoked")
        check_reader()
        check_profiles(db)
        print(f"IPv{family} Same-name devices stayed distinct. Restore rejected four profile changes.")
        print(f"IPv{family} Pending MCP read denied after rotation. Retired viewer stayed blocked over HTTPS.")

        with boot_verified_copy(admin, db, resolve, lambda: search(shared, viewer)) as recovered:
            slots = {("lab", m2.SESSION): b}
            enforcement.owners(recovered, slots)
            with socket.socket(SERVER[family][0], socket.SOCK_DGRAM) as wire:
                wire.bind((CLIENT[family], CONTROL_PORT))
                peer = udp_control.Peer(wire, address, {m2.SESSION: b})
                with udp_attempt(peer, a, "denied", viewer):
                    pass
                with udp_attempt(peer, a, "ineligible"):
                    pass
            m2.acknowledge(send, m2.request(m2.STOP, a))
            m2.acknowledge(send, m2.request(m2.INTERIM, b))
            enforcement.owners(recovered, slots)
            m2.addresses(recovered, b, shared)
            fresh = enforcement.fresh_decisions(
                recovered, family, "lab", slots, certs,
                lambda cert, **opts: authenticate(cert, database=recovered, **opts))
            assert fresh != b
            private.append(fresh)
            assert m3.snapshot(recovered)[:4] == committed[:4]
            restored = copy(admin)
            restored.path = root / RECOVERED
            with operations.session(restored, viewer) as reader:
                assert reader.search(prefix) == rows
                assert reader.search(rotated) == rows[1:]
        assert resolve.truncated(lambda: search(shared, viewer)) == [current, old]
        check_device_status(admin, resolve, viewer, open_a=0)
        print(f"IPv{family} Verified copy booted without DNS. A stayed disabled and B kept its binding.")
        return viewer


def retry_issuance(db, resolve, request):
    # Abort the receipt insert before the transaction can commit.
    before = enrollment.snapshot(db)
    receipts = m1.count(db, "certificate_issuances")
    with console.injected_failure(db, "INSERT ON certificate_issuances"):
        resolve.truncated(lambda: request(expected=503))
        assert enrollment.snapshot(db) == before
    leaf = resolve.truncated(request)
    assert m1.count(db, "certificate_issuances") == receipts + 1
    return leaf


def rotate_issuer(issuer, db, address, resolve):
    root = issuer.root
    issuer.log = root / "initial.log"
    first = enrollment.csr(root, "first")
    first_token = issuer.invite(first)

    def issue(**options):
        return issuer.post(address, first_token, first, groups=m1.BOTH, **options)

    resolve.interrupt(issue, lambda: enrollment.snapshot(db))
    issue(name="wrong.test", expected=None)
    original = retry_issuance(db, resolve, issue)
    issued = enrollment.snapshot(db)
    assert issue() == original and enrollment.snapshot(db) == issued
    old = enrollment.install(root, "first", original, "prior")
    restart("renewal")
    issuer.log = root / "renewal.log"
    issue(expected=403)
    assert enrollment.snapshot(db) == issued

    second = enrollment.csr(root, "second")
    token = issuer.invite(second)

    def renew(cert=old, **options):
        return issuer.post(address, token, second, renew=True, cert=cert, groups=m1.BOTH, **options)

    pending = enrollment.snapshot(db)
    renew(cert="b", expected=403)
    renew(name="wrong.test", expected=None)
    resolve.interrupt(renew, lambda: enrollment.snapshot(db))
    assert enrollment.snapshot(db) == pending
    replacement = retry_issuance(db, resolve, renew)
    committed = enrollment.snapshot(db)

    # Model a lost response. Reuse the original proof only after restarting
    # with the same signer and recovering DNS. Never create a third receipt.
    restart("retry")
    issuer.log = root / "retry.log"
    resolve.interrupt(renew, lambda: enrollment.snapshot(db))
    assert resolve.truncated(renew) == replacement and enrollment.snapshot(db) == committed
    new = enrollment.install(root, "second", replacement, "ca")

    def issuer_id(name):
        der = ssl.PEM_cert_to_DER_cert((root / f"{name}.pem").read_text())
        return hashlib.sha256(der).hexdigest()

    assert old != new and issuer_id("prior") != issuer_id("ca")
    assert db.execute("""SELECT c.id,c.issuer_id,c.user_id,c.device_id,i.prior_cert_id
                         FROM certificate_issuances i JOIN certificates c ON c.id=i.cert_id
                         ORDER BY i.rowid""").fetchall() == [
        (old, issuer_id("prior"), "alice", m3.DEVICE, None),
        (new, issuer_id("ca"), "alice", m3.DEVICE, old)]
    print(f"IPv{resolve.family} Enrollment and renewal each recovered one receipt after DNS failure.")
    return old, new


def exercise(binary, root, family, resolve):
    address = SERVER[family][1]
    issuer = enrollment.Lab(binary, root, [address], resolve=resolve)
    admin = management.Management(binary, root, [address], resolve=resolve)
    admin.mode = issuer.mode = "required"
    with closing(sqlite3.connect(issuer.path)) as db:
        db.execute("PRAGMA foreign_keys=ON")
        enrollment.provision(root, db)
        certs = rotate_issuer(issuer, db, address, resolve)
        admin.log = issuer.log

        def post(route, data, **options):
            return admin.post(address, route, data, groups=m1.BOTH, **options)

        def recovered_post(route, data, **options):
            return resolve.truncated(lambda: post(route, data, **options))

        key = dict(device=m3.DEVICE)
        change = dict(key, expected_version=1, vlan=30)
        post(management.GET, key, cert=None, expected=None)
        before = management.snapshot(db)
        resolve.truncated(lambda: post(management.SET, change, token=m3.VIEWER, expected=403))
        assert management.snapshot(db) == before
        assert post(management.GET, key, token=m3.VIEWER) == dict(vlan=10, policy_version=1)
        resolve.interrupt(lambda: post(management.SET, change), lambda: management.snapshot(db))
        management.fail_then_retry(recovered_post, db, management.SET, change, 30, 2)
        undo = dict(key, expected_version=2, restore_version=1)
        resolve.interrupt(lambda: post(management.ROLLBACK, undo), lambda: management.snapshot(db))
        changed = management.snapshot(db)
        recovered_post(management.ROLLBACK, undo, token=m3.VIEWER, expected=403)
        assert management.snapshot(db) == changed
        management.fail_then_retry(recovered_post, db, management.ROLLBACK, undo, 10, 3)
        print(f"IPv{family} VLAN change and rollback each committed once after DNS and audit recovery.")
        assert post(management.GET, key, token=m3.VIEWER) == dict(vlan=10, policy_version=3)
        assert post(management.SEARCH, dict(address=address, limit=1)) == []
        viewer = session_history(root, db, resolve, post, certs, admin)
        assert post(management.GET, dict(device="b"), token=viewer) == dict(vlan=20, policy_version=1)
        assert not db.execute("PRAGMA foreign_key_check").fetchall()
    (root / "expected").write_text(f"{resolve.queries} {resolve.tcp_queries}")
    (root / f"done-{PHASES[-1]}").touch()
    wait_for("finished")
    for phase in PHASES:
        logs = (root / f"{phase}.log").read_bytes()
        assert all(value not in logs for value in issuer.private + admin.private)


def client(binary, family):
    wait_for("ready-initial")
    key = ROOT / "nas.key"
    lab.KEY = key.read_bytes()
    key.unlink()
    assert len(lab.KEY) == 48
    resolve = SystemResolver(family)
    exercise(binary, ROOT, family, resolve)
    # Nine interrupted operations and two probes per outage.
    assert resolve.timeouts == 9 + 2 * 7, resolve.timeouts
    print(f"IPv{family} system DNS across veth: {resolve.queries} UDP queries, "
          f"{resolve.tcp_queries} same-family TCP retries.")
    print("Truncated DNS recovered over TCP. Empty and wrong-family TCP answers blocked operations.")
    for fault, results in resolve.errors.items():
        assert results.keys() == ({"TCP"} if fault == "short" else {"UDP", "TCP"})
        assert all(sum(counts.values()) == 9 for counts in results.values())
        label = "short TCP frame" if fault == "short" else fault.upper()
        print(f"DNS {label} resolver results", results)
    print("UDP and TCP DNS SERVFAIL blocked operations. Same-family retry passed.")
    print("DNS REFUSED blocked all nine operations on UDP and TCP. Same-family recovery passed.")
    print("NXDOMAIN and incomplete TCP replies blocked all nine operations. Same-family recovery passed.")
    print("Issuer rotation preserved ownership. Retry returned the same certificate. Trust rollback kept A revoked.")
    print("Missing records, wrong-family answers and DNS timeouts blocked writes. Recovery passed.")
    print("Console revocation committed once. B stayed active. Live enforcement unknown.")
    print("Both A credentials denied. B retained the reused session. Audit history matched after DNS recovery.")
    print("DNS outage spanned restart. Stale review denied. MCP and HTTPS agreed on B's session.")
    print("RadSec Disconnect used the original stream during DNS loss. B kept its binding.")
    print("RadSec timed out during DNS loss. B kept its session and took over A's ID after restart.")
    print("Offline MCP and recovered HTTPS matched four traces. Each Stop closed only its own B grant.")
    print("RadSec reconnect recovered after DNS failure. Stop closed only B's RadSec binding.")
    print(f"IPv{family} UDP Disconnect crossed the veth during DNS loss. "
          "Late NAK ignored. B retained the reused session.")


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
