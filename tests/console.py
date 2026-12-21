"""Browser management HTTPS, authorization and recovery across all listener stacks."""
import argparse
from contextlib import contextmanager
import hashlib
from html import unescape
from http.client import HTTPResponse, RemoteDisconnected
import json
from pathlib import Path
import re
import socket
import ssl
import subprocess
import sys
import tempfile
from urllib.parse import urlencode

import enrollment
import m1
import m1_lab as lab
import m2
import m3
import management


HOST = f"radix.test:{management.PORT}"
ORIGIN = f"https://{HOST}"
COOKIE = f"__Host-radix-console-{management.PORT}"
NEW_DEVICE = "enrollment-lab"
PAGES = {
    "": "Access overview",
    "owners": "Owners",
    "devices": "Devices",
    "sessions": "Sessions",
    "network": "Network",
    "credentials": "Credentials",
    "policies": "Policies",
    "enforcement": "Enforcement",
    "diagnostics": "Access diagnostics",
    "audit": "Audit",
    "system": "System",
}


def field(page, name):
    match = re.search(rf'name="{name}" value="([a-f0-9]{{64}})"', page)
    assert match, f"Expected form field {name}"
    return match[1]


def login_state(client, *, signed_in=False):
    """Check the shared login-page contract for either HTTPS listener."""
    cookie = client.cookie
    headers, body = client.request("/console/login/state")
    assert headers["Content-Type"].startswith("application/json")
    assert headers["Cache-Control"] == "no-store"
    state = json.loads(body)
    assert state["signed_in"] is signed_in
    if signed_in:
        assert set(state) == {"signed_in"}
        assert cookie and client.cookie == cookie and "Set-Cookie" not in headers
    else:
        assert set(state) == {"signed_in", "csrf", "expires_in_ms"}
        assert re.fullmatch(r"[0-9a-f]{64}", state["csrf"])
        assert type(state["expires_in_ms"]) is int and state["expires_in_ms"] > 0
        assert client.cookie
    return state


def back_link(page):
    match = re.search(r'<a class="rx-button rx-quiet rx-back" href="([^"]+)">', page)
    assert match, "Expected a visible back link"
    return unescape(match[1])


class Client:
    def __init__(self, root, ip, cert="operator", *, resolve=None):
        self.ip = ip
        self.resolve = resolve
        self.context = ssl.create_default_context(cafile=root / "ca.pem")
        if cert:
            self.context.load_cert_chain(root / f"{cert}.pem", root / f"{cert}.key")
        self.cookie = None
        self.csrf = None

    def request(self, path, form=None, *, expect=200, host=HOST, origin=ORIGIN):
        method = "GET" if form is None else "POST"
        headers = [f"{method} {path} HTTP/1.1", f"Host: {host}", "Connection: close"]
        if self.cookie:
            headers.append(f"Cookie: {self.cookie}")
        body = b""
        if form is not None:
            body = urlencode(form).encode()
            if origin is not None:
                headers.append(f"Origin: {origin}")
            headers.extend(("Content-Type: application/x-www-form-urlencoded",
                            f"Content-Length: {len(body)}"))
        wire = "\r\n".join(headers).encode() + b"\r\n\r\n" + body
        ip = self.resolve("radix.test") if self.resolve else self.ip
        try:
            with socket.create_connection((ip, management.PORT), timeout=5) as tcp:
                with self.context.wrap_socket(tcp, server_hostname="radix.test") as tls:
                    tls.sendall(wire)
                    response = HTTPResponse(tls)
                    response.begin()
                    payload = response.read()
        except (ssl.SSLError, RemoteDisconnected, ConnectionResetError, BrokenPipeError):
            assert expect is None, (method, path, "unexpected TLS failure")
            return None, ""
        assert response.status == expect, (method, path, response.status, expect)
        assert response.headers["Cache-Control"] == "no-store"
        assert response.headers["X-Content-Type-Options"] == "nosniff"
        assert "frame-ancestors 'none'" in response.headers["Content-Security-Policy"]
        text = payload.decode()
        assert all(key.hex() not in text for key in (m3.ADMIN, m3.VIEWER, m3.DISABLED))
        if value := response.headers.get("Set-Cookie"):
            assert value.startswith(f"{COOKIE}=")
            assert all(part in value for part in ("Path=/", "Secure", "HttpOnly", "SameSite=Strict"))
            assert "Domain=" not in value
            self.cookie = None if "Max-Age=0" in value else value.split(";", 1)[0]
        return response.headers, text

    def login(self, token, *, expect=303):
        _, page = self.request("/console/login")
        old_cookie = self.cookie
        csrf = field(page, "csrf")
        headers, _ = self.request("/console/login", {"csrf": csrf, "token": token.hex()},
                                  expect=expect)
        if expect == 303:
            assert headers["Location"] == "/console/" and old_cookie != self.cookie
            _, home = self.request("/console/")
            self.csrf = field(home, "csrf")
            assert csrf != self.csrf

    def post(self, path, *, expect=200, **form):
        return self.request(path, {"csrf": self.csrf, **form}, expect=expect)

    def review(self, page, **form):
        _, html = self.post(f"/console/{page}/review", **form)
        return field(html, "confirmation"), html

    def apply(self, page, confirmation, *, expect=200):
        return self.post(f"/console/{page}/apply", confirmation=confirmation, expect=expect)


def certificates(root):
    management.fixtures(root)
    # Browsers and strict system clients require the direct issuer key ID.
    for name in ("server.ext", "client.ext"):
        with (root / name).open("a") as extensions:
            extensions.write("subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid:always\n")
    for args in (
        ("req", "-new", "-key", "server.key", "-subj", "/CN=server", "-out", "server.csr"),
        ("x509", "-req", "-in", "server.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
         "-days", "2", "-set_serial", "10", "-extfile", "server.ext", "-out", "server.pem"),
        ("x509", "-req", "-in", "operator.csr", "-CA", "other.pem", "-CAkey", "other.key",
         "-days", "2", "-set_serial", "11", "-extfile", "client.ext", "-out", "operator.pem"),
    ):
        subprocess.run(["openssl", *args], cwd=root, check=True, capture_output=True, timeout=10)


class Fixture(management.Management):
    def configure(self, mode, ca="other.pem"):
        super().configure(mode, ca)
        hosts = [f"[{ip}]" if ":" in ip else ip for ip in self.ips]
        bind = json.dumps([f"{host}:{enrollment.PORT}" for host in hosts])
        with self.config.open("a") as config:
            config.write(f"""
[console]
origins = ["{ORIGIN}"]
[enrollment]
bind = {bind}
issuer_file = "ca.pem"
issuer_key_file = "ca.key"
cert_file = "server.pem"
key_file = "server.key"
post_quantum = "{mode}"
""")

    def initialize(self):
        certificates(self.root)
        m1.build_peer(self.root)
        for args in (
            ("req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
             "-nodes", "-subj", "/CN=second-operator", "-keyout", "second.key",
             "-out", "second.csr"),
            ("x509", "-req", "-in", "second.csr", "-CA", "other.pem", "-CAkey", "other.key",
             "-days", "2", "-set_serial", "12", "-extfile", "client.ext", "-out", "second.pem"),
        ):
            subprocess.run(["openssl", *args], cwd=self.root, check=True, capture_output=True, timeout=10)
        with lab.server(self.binary, self.root, self.ips, fragment_size=300,
                        separate_nas=len(self.ips) == 2) as db:
            m3.enroll(self.root, db)
            with db:
                db.execute("INSERT INTO devices VALUES (?,'b','active')", (NEW_DEVICE,))
                db.execute("INSERT INTO device_policies VALUES (?,30,1)", (NEW_DEVICE,))
                db.execute("INSERT INTO devices VALUES ('synthetic-<device>','b','active')")

    def observe_sessions(self, db):
        first_ip, second_ip = self.ips[0], self.ips[-1]
        first = m1.authenticate(self.root, db, first_ip, "TLS1.3", expected_vlan=10)
        second = m1.authenticate(self.root, db, second_ip, "TLS1.3", cert="b", expected_vlan=20)
        self.private.extend((first, second))
        second_session = m2.SESSION if len(self.ips) == 2 else b"second-synthetic-session"
        with m2.accounting(first_ip) as send:
            m2.acknowledge(send, m2.request(m2.START, first, addresses=(m2.FIRST, m2.V4_HOST)))
            m2.acknowledge(send, m2.request(m2.INTERIM, first, addresses=(m2.ROTATED, m2.V4_HOST)))
        with m2.accounting(second_ip) as send:
            m2.acknowledge(send, m2.request(m2.START, second, addresses=(m2.FIRST, m2.V4_HOST),
                                           session=second_session))
        ids = [db.execute("SELECT trace_id FROM grants WHERE id=?", (grant.decode(),)).fetchone()[0]
               for grant in (first, second)]
        return ids, (first.decode(), second.decode())


def inspect_pages(fixture, db, client, ids, grants):
    for path, title in PAGES.items():
        _, html = client.request(f"/console/{path}")
        assert f"<h1>{title}</h1>" in html, path
        assert all(secret not in html for secret in grants)
        assert m2.SESSION.decode() not in html and lab.KEY.decode() not in html
        if path in ("policies", "credentials", "enforcement"):
            assert html.count('<select class="rx-select" name="device"') == 1
            assert f'action="/console/{path}/review"' not in html
            assert "synthetic-<device>" not in html
            # The synthetic device has no policy and cannot be a policy change target.
            assert ('value="synthetic-&lt;device&gt;"' in html) == (path != "policies")
    _, overview = client.request("/console/")
    assert "Recent access records" in overview and "lab" in overview
    assert "Quick actions" in overview and "Enrollment is bound to loopback only." in overview
    ca_headers, ca_body = client.request("/console/ca.pem")
    assert ca_headers["Content-Type"].startswith("application/x-pem-file")
    assert ca_body == (fixture.root / "ca.pem").read_text()
    _, escaped = client.request("/console/devices?device=synthetic-%3Cdevice%3E")
    assert "synthetic-&lt;device&gt;" in escaped and "synthetic-<device>" not in escaped
    client.request("/console/devices?device=missing", expect=404)
    device_list = f"/console/devices?q={m3.DEVICE}&limit=1"
    _, devices = client.request(device_list)
    assert m3.DEVICE in devices and "Owner" in devices and '(<code class="rx-code">b</code>)' in devices
    detail_link = re.search(r'<a\b[^>]*href="([^"]+)">Unnamed device</a>', devices)
    assert detail_link
    detail_path = unescape(detail_link[1])
    _, device_detail = client.request(detail_path)
    assert "Device details" in device_detail and back_link(device_detail) == device_list
    policy_link = re.search(r'<a class="rx-button" href="([^"]+)">View policy</a>', device_detail)
    assert policy_link
    _, linked_policy = client.request(unescape(policy_link[1]))
    assert back_link(linked_policy) == f"/console/devices?device={m3.DEVICE}&q={m3.DEVICE}&limit=1"
    for target in ("https://outside.example/", "//outside.example/", "/console/login",
                   "/console/devices?back=%2Fconsole%2F", "/console/devices?q=%0D%0Aevil",
                   "/console/devices?unrecognized=1", "/console/devices#unsafe"):
        client.request("/console/devices?" + urlencode({"back": target}), expect=400)
    _, restricted = client.request("/console/devices?back=%2Fconsole%2Foperators")
    assert "rx-back" not in restricted
    _, sessions = client.request(f"/console/sessions?device={m3.DEVICE}&limit=1&session={ids[0]}")
    assert all(value in sessions for value in (m2.FIRST, m2.ROTATED, m2.V4_HOST))
    assert back_link(sessions) == f"/console/sessions?device={m3.DEVICE}&limit=1"
    assert db.execute("SELECT count(*) FROM accounting_bindings WHERE closed_at IS NULL").fetchone() == (2,)
    client.request(f"/console/sessions?device=b&session={ids[0]}", expect=404)
    _, endpoint = client.request("/console/network?nas=lab")
    assert fixture.ips[0] in endpoint and back_link(endpoint) == "/console/network"
    _, policies = client.request(f"/console/policies?device={m3.DEVICE}")
    assert "Configured VLAN" in policies and "/console/policies/review" not in policies
    _, diagnostics = client.post("/console/diagnostics", address=m2.V4_HOST, limit=20)
    assert "2001:db8:" not in diagnostics.replace('placeholder="2001:db8:10::/64"', "")
    assert m3.DEVICE not in diagnostics and all(grant not in diagnostics for grant in grants)
    assert "2 matching grants returned" in diagnostics
    _, diagnostics = client.post("/console/diagnostics", address=m2.PREFIX, limit=20)
    assert "2 matching grants returned" in diagnostics and m3.DEVICE not in diagnostics
    client.post("/console/diagnostics", address="2001:db8::1/64", limit=20, expect=400)
    for filename, content_type in (
        ("console.css", "text/css"),
        ("console.js", "text/javascript"),
        ("logo.svg", "image/svg+xml"),
        ("favicon.svg", "image/svg+xml"),
        ("site.webmanifest", "application/manifest+json"),
    ):
        headers, body = client.request(f"/console/assets/{filename}")
        assert headers["Content-Type"].startswith(content_type) and len(body) > 100


def guards(fixture, ip, viewer):
    root = fixture.root
    reply, _ = Client(root, ip).request("/console/", expect=303)
    assert reply["Location"] == "/console/login"
    for cert in (None, "a"):
        Client(root, ip, cert).request("/console/login", expect=None)
        Client(root, ip, cert).request("/console/login/state", expect=None)
    Client(root, ip).request("/console/login", expect=403, host="other.test:19443")
    Client(root, ip).request("/console/login/state", expect=403, host="other.test:19443")
    Client(root, ip).login(m3.DISABLED, expect=403)
    old_cookie = viewer.cookie
    alternate = Client(root, ip, "second")
    alternate.cookie = old_cookie
    reply, _ = alternate.request("/console/", expect=303)
    assert reply["Location"] == "/console/login"
    good = {"csrf": viewer.csrf, "address": m2.FIRST, "limit": 10}
    for origin in (None, "https://other.test"):
        viewer.request("/console/diagnostics", good, origin=origin, expect=403)
    viewer.request("/console/diagnostics", dict(good, csrf="0" * 64), expect=403)
    for name, fields in (
        ("policies", dict(device=m3.DEVICE, expected_version=1, vlan=99)),
        ("credentials", dict(device=NEW_DEVICE, csr_sha256="ab" * 32, ttl_secs=600)),
        ("enforcement", dict(device=m3.DEVICE, reason="retired")),
    ):
        viewer.post(f"/console/{name}/review", expect=403, **fields)
        viewer.post(f"/console/{name}/apply", expect=403, confirmation="0" * 64)


@contextmanager
def injected_failure(db, operation, condition=""):
    with db:
        db.execute(f"""CREATE TRIGGER console_injected_failure BEFORE {operation}
                       {condition} BEGIN SELECT RAISE(ABORT,'synthetic failure'); END""")
    try:
        yield
    finally:
        with db:
            db.execute("DROP TRIGGER console_injected_failure")


def policy_rows(db):
    return db.execute("SELECT vlan_id,policy_version FROM device_policies WHERE device_id=?",
                      (m3.DEVICE,)).fetchone()


def device_choices(db, admin):
    # Operators may assign the same name and type to two different devices.
    with db:
        db.executemany("INSERT INTO device_profiles VALUES (?,?,?,1)",
                       [(device, "Lobby <A>", 'Laptop "B"') for device in (NEW_DEVICE, m3.DEVICE)])
    label = "Lobby &lt;A&gt; · Laptop &quot;B&quot;"
    for route in ("policies", "credentials", "enforcement"):
        _, page = admin.request(f"/console/{route}?device={m3.DEVICE}")
        assert "Lobby <A>" not in page and 'Laptop "B"' not in page
        assert f'<option value="{m3.DEVICE}" selected>{label} · {m3.DEVICE}</option>' in page
        assert f'<option value="{NEW_DEVICE}">{label} · {NEW_DEVICE}</option>' in page
        if route != "policies":
            assert '<select class="rx-select" name="device" required>' in page

    # The first 50 suggestions must not prevent access to an exact device beyond them.
    with db:
        db.executemany("INSERT INTO devices VALUES (?,'b','active')",
                       [(f"a-desk-{i:02}",) for i in range(50)])
    _, page = admin.request(f"/console/enforcement?device={m3.DEVICE}")
    assert '<datalist id="device-filter">' in page and '<datalist id="device-target">' in page
    assert f'value="{m3.DEVICE}" label="{label} · {m3.DEVICE}"' in page
    assert NEW_DEVICE not in page and 'value="a-desk-49"' in page
    admin.request("/console/enforcement?device=unregistered", expect=404)
    with db:
        db.execute("DELETE FROM devices WHERE id GLOB 'a-desk-[0-9][0-9]'")


def assert_review_target(page, device):
    assert "Lobby &lt;A&gt;" in page and "Laptop &quot;B&quot;" in page
    assert f'<code class="rx-code">{device}</code>' in page


def change_policy(db, admin, second):
    fields = dict(device=m3.DEVICE, expected_version=1, vlan=30)
    source = f"/console/policies?device={m3.DEVICE}&limit=7"
    review, page = admin.review("policies", back=source, **fields)
    assert_review_target(page, m3.DEVICE)
    assert "Proposed VLAN" in page and back_link(page) == source and policy_rows(db) == (10, 1)
    with injected_failure(db, "INSERT ON audit_logs"):
        _, error = admin.post("/console/policies/apply", confirmation=review, back=source, expect=503)
        assert back_link(error) == source
        assert policy_rows(db) == (10, 1)
    admin.apply("policies", review, expect=409)

    stale, _ = admin.review("policies", **fields)
    review, _ = second.review("policies", back=source, **fields)
    admin.apply("policies", review, expect=409)
    reply, _ = second.post("/console/policies/apply", confirmation=review, back=source, expect=303)
    assert reply["Location"] == source
    assert policy_rows(db) == (30, 2)
    admin.apply("policies", stale, expect=409)
    second.apply("policies", review, expect=409)
    admin.post("/console/policies/review", expect=409, **fields)

    rollback = dict(device=m3.DEVICE, expected_version=2, restore_version=1)
    review, _ = admin.review("policies", **rollback)
    with injected_failure(db, "INSERT ON audit_logs"):
        admin.apply("policies", review, expect=503)
        assert policy_rows(db) == (30, 2)
    review, _ = admin.review("policies", **rollback)
    admin.apply("policies", review, expect=303)
    assert policy_rows(db) == (10, 3)
    assert db.execute("SELECT policy_version,vlan_id FROM policy_history WHERE device_id=? "
                      "ORDER BY policy_version", (m3.DEVICE,)).fetchall() == [(1, 10), (2, 30), (3, 10)]


def issue_invitation(fixture, db, admin, ip):
    csr = enrollment.csr(fixture.root, "console-client")
    digest = hashlib.sha256(csr).hexdigest()
    fields = dict(device=NEW_DEVICE, csr_sha256=digest, ttl_secs=600)
    with db:
        db.execute("INSERT INTO devices VALUES ('expired-only','b','active')")
        db.execute("INSERT INTO device_policies VALUES ('expired-only',30,1)")
        db.execute("""INSERT INTO certificates VALUES
                      ('past','fixture',x'01','b','expired-only',unixepoch()-120,unixepoch()-60)""")
        db.execute("INSERT INTO devices VALUES ('disabled-only','b','disabled')")
        db.execute("INSERT INTO device_policies VALUES ('disabled-only',30,1)")
    _, blocked = admin.request("/console/credentials?device=expired-only")
    assert 'data-device-state="expired"' in blocked and 'name="allow_expired"' in blocked
    _, disabled = admin.request("/console/credentials?device=disabled-only")
    assert 'data-device-state="disabled"' in disabled and 'action="/console/credentials/review"' not in disabled
    _, warning = admin.post("/console/credentials/review", expect=409, device="expired-only",
                            csr_sha256=digest, ttl_secs=600)
    assert "Renewal unavailable" in warning
    assert db.execute("SELECT count(*) FROM enrollment_invitations").fetchone() == (0,)
    rsa_pem = subprocess.check_output([
        "openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes", "-sha256",
        "-keyout", str(fixture.root / "rsa-reject.key"), "-subj", "/CN=rsa-reject",
    ], timeout=10).decode()
    _, rejected = admin.post("/console/credentials/review", expect=400, device=NEW_DEVICE,
                             csr_sha256=rsa_pem, ttl_secs=600)
    assert "ECDSA P-256" in rejected
    assert db.execute("SELECT count(*) FROM enrollment_invitations").fetchone() == (0,)
    csr_pem = ssl.DER_cert_to_PEM_cert(csr).replace("CERTIFICATE", "CERTIFICATE REQUEST")
    review, page = admin.review("credentials", device=NEW_DEVICE, csr_sha256=csr_pem, ttl_secs=600)
    assert_review_target(page, NEW_DEVICE)
    assert digest in page and "Review enrollment invitation" in page
    with injected_failure(db, "INSERT ON audit_logs"):
        admin.apply("credentials", review, expect=503)
        assert db.execute("SELECT count(*) FROM enrollment_invitations").fetchone() == (0,)
    admin.apply("credentials", review, expect=409)
    review, _ = admin.review("credentials", **fields)
    token = invitation_token(fixture, admin, review)
    admin.apply("credentials", review, expect=409)
    _, credentials = admin.request(f"/console/credentials?device={NEW_DEVICE}")
    assert token.decode() not in credentials and digest not in credentials and NEW_DEVICE in credentials
    issuer = enrollment.Lab(fixture.binary, fixture.root, fixture.ips)
    issuer.mode, issuer.log = fixture.mode, fixture.log
    leaf = issuer.post(ip, token, csr)
    assert leaf == issuer.post(ip, token, csr)
    installed = enrollment.install(fixture.root, "console-client", leaf, "ca")
    m1.authenticate(fixture.root, db, ip, "TLS1.3", cert=installed, expected_vlan=30)
    _, credentials = admin.request(f"/console/credentials?device={NEW_DEVICE}")
    assert "Redeemed" in credentials and token.decode() not in credentials

    csr = enrollment.csr(fixture.root, "console-renewed-client")
    digest = hashlib.sha256(csr).hexdigest()
    review, page = admin.review("credentials", device=NEW_DEVICE, csr_sha256=digest, ttl_secs=600)
    assert "Review renewal invitation" in page
    token = invitation_token(fixture, admin, review)
    issuer.post(ip, token, csr, expected=403)
    replacement = issuer.post(ip, token, csr, renew=True, cert=installed)
    replacement = enrollment.install(fixture.root, "console-renewed-client", replacement, "ca")
    m1.authenticate(fixture.root, db, ip, "TLS1.3", cert=replacement, expected_vlan=30)


def invitation_token(fixture, admin, review):
    _, result = admin.apply("credentials", review)
    match = re.search(r'>([a-f0-9]{64})</textarea>', result)
    assert match and "Invitation issued" in result
    assert "/console/ca.pem" in result and "curl --cacert ca.pem" in result
    assert "wpa_supplicant.conf" in result and "--data-binary @device.csr.der" in result
    token = match[1].encode()
    fixture.private.append(token)
    return token


def revoke(db, admin):
    fields = dict(device=m3.DEVICE, reason="retired")
    review, page = admin.review("enforcement", **fields)
    assert_review_target(page, m3.DEVICE)
    assert "Review" in page and "revok" in page.lower()
    before = m3.snapshot(db)
    with injected_failure(db, "INSERT ON revocation_outbox",
                          "WHEN (SELECT count(*) FROM revocation_outbox)=1"):
        admin.apply("enforcement", review, expect=503)
        assert m3.snapshot(db) == before
    admin.apply("enforcement", review, expect=409)
    review, _ = admin.review("enforcement", **fields)
    reply, _ = admin.apply("enforcement", review, expect=303)
    assert reply["Location"] == f"/console/enforcement?device={m3.DEVICE}"
    _, page = admin.request(reply["Location"])
    assert "Revocation committed" in page and "Unknown" in page
    assert db.execute("SELECT count(*) FROM revocation_outbox").fetchone() == (2,)
    assert db.execute("SELECT status FROM devices WHERE id=?", (m3.DEVICE,)).fetchone() == ("disabled",)
    assert db.execute("SELECT status FROM devices WHERE id='b'").fetchone() == ("active",)
    assert db.execute("SELECT count(*) FROM accounting_bindings WHERE closed_at IS NULL").fetchone() == (2,)
    committed = m3.snapshot(db)
    review, _ = admin.review("enforcement", **fields)
    reply, _ = admin.apply("enforcement", review, expect=303)
    _, page = admin.request(reply["Location"])
    assert "already revoked" in page and m3.snapshot(db) == committed


def exercise(fixture):
    fixture.initialize()
    with fixture.service() as db:
        if len(fixture.ips) == 1:
            absent = lab.V6 if fixture.ips[0] == lab.V4 else lab.V4
            try:
                with socket.create_connection((absent, management.PORT), timeout=1):
                    raise AssertionError("Unexpected management listener for the other address family")
            except ConnectionRefusedError:
                pass
        ids, grants = fixture.observe_sessions(db)
        for ip in fixture.ips:
            viewer = Client(fixture.root, ip)
            viewer.login(m3.VIEWER)
            guards(fixture, ip, viewer)
            inspect_pages(fixture, db, viewer, ids, grants)
            signed_in = viewer.cookie
            headers, _ = viewer.post("/console/logout", expect=303)
            assert headers["Location"] == "/console/login" and "Max-Age=0" in headers["Set-Cookie"]
            viewer.request("/console/", expect=303)
            viewer.request("/console/ca.pem", expect=303)
            viewer.cookie = signed_in
            viewer.request("/console/", expect=303)
            viewer.request("/console/ca.pem", expect=303)

        ip = fixture.ips[0]
        admin, second = Client(fixture.root, ip), Client(fixture.root, ip)
        admin.login(m3.ADMIN)
        second.login(m3.ADMIN)
        device_choices(db, admin)
        change_policy(db, admin, second)
        issue_invitation(fixture, db, admin, ip)
        revoke(db, admin)
        _, audit = admin.request("/console/audit?action=policy_rolled_back")
        assert "Policy rolled back" in audit and m3.DEVICE in audit
        with db:
            db.execute("UPDATE local_operators SET role='viewer' WHERE id='owner'")
        headers, _ = second.request("/console/", expect=303)
        assert headers["Location"] == "/console/login"
        with db:
            db.execute("UPDATE local_operators SET role='admin' WHERE id='owner'")
        assert fixture.post(ip, management.GET, {"device": "b"}, token=m3.VIEWER) == {
            "vlan": 20, "policy_version": 1,
        }

        # Keep an unsubmitted token form open across the service restart.
        pending = Client(fixture.root, ip)
        _, login = pending.request("/console/login")
        old_form = {"csrf": field(login, "csrf"), "token": m3.ADMIN.hex()}
    with fixture.service() as db:
        admin.request("/console/", expect=303)
        version = db.execute("PRAGMA data_version").fetchone()
        pending.request("/console/login", old_form, origin=None, expect=403)
        response, _ = pending.request("/console/login", old_form, expect=303)
        assert response["Location"] == "/console/login"
        # Follow the redirect as a browser without JavaScript would.
        _, login = pending.request(response["Location"])
        csrf = field(login, "csrf")
        assert csrf != old_form["csrf"]
        cookie = pending.cookie
        assert login_state(pending)["csrf"] == csrf and pending.cookie == cookie
        _, retry = pending.request("/console/login", old_form, expect=403)
        assert field(retry, "csrf") == csrf and 'name="token"' in retry
        assert db.execute("PRAGMA data_version").fetchone() == version
        response, _ = pending.request("/console/login", {"csrf": csrf, "token": m3.VIEWER.hex()},
                                      expect=303)
        assert response["Location"] == "/console/" and pending.cookie != cookie
        login_state(pending, signed_in=True)
        # A second tab posting an old admin form cannot replace this viewer.
        signed_in = pending.cookie
        response, _ = pending.request("/console/login", old_form, expect=303)
        assert response["Location"] == "/console/" and "Set-Cookie" not in response
        assert pending.cookie == signed_in
        _, home = pending.request("/console/")
        pending.csrf = field(home, "csrf")
        pending.post("/console/policies/review", device="b", expected_version=1, vlan=99, expect=403)
        admin.login(m3.ADMIN)
        _, page = admin.request(f"/console/enforcement?device={m3.DEVICE}")
        assert "Unknown" in page and db.execute("SELECT count(*) FROM revocation_outbox").fetchone() == (2,)
        for ip in fixture.ips:
            m1.authenticate(fixture.root, db, ip, "TLS1.3", expected="reject_revoked")
            m1.authenticate(fixture.root, db, ip, "TLS1.3", cert="b", expected_vlan=20)
    print("Console pages, roles, workflows and recovery passed", fixture.ips)


def browser_fixture(fixture):
    fixture.initialize()
    with fixture.service() as db:
        fixture.observe_sessions(db)
        for name, token in (("admin", m3.ADMIN), ("viewer", m3.VIEWER)):
            path = fixture.root / f"{name}.token"
            path.touch(mode=0o600, exist_ok=False)
            path.write_text(token.hex() + "\n")
        print(json.dumps({
            "origin": ORIGIN,
            "server_ca": str(fixture.root / "ca.pem"),
            "client_cert": str(fixture.root / "operator.pem"),
            "client_key": str(fixture.root / "operator.key"),
            "admin_token": str(fixture.root / "admin.token"),
            "viewer_token": str(fixture.root / "viewer.token"),
            "device": m3.DEVICE,
            "database": str(fixture.path),
        }), flush=True)
        sys.stdin.readline()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--browser-fixture", action="store_true",
                        help="Offer a disposable dual-stack fixture until stdin closes")
    args = parser.parse_args()
    if not __debug__ or m1.PIPE:
        raise SystemExit("Run with assertions and real local sockets")
    if args.browser_fixture:
        with tempfile.TemporaryDirectory(prefix="radix-console-") as directory:
            browser_fixture(Fixture(args.binary.resolve(), Path(directory), m1.STACKS[-1]))
    else:
        for stack in m1.STACKS:
            with tempfile.TemporaryDirectory(prefix="radix-console-") as directory:
                exercise(Fixture(args.binary.resolve(), Path(directory), stack))
