"""Managed identities, delegated permissions and record lists over browser HTTPS."""

import argparse
import base64
from contextlib import ExitStack, closing
from datetime import datetime, timezone
from html import unescape
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import shutil
import socket
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import time
from urllib.parse import parse_qs, urldefrag, urlencode, urlsplit
from urllib.request import urlopen

import console
import enrollment
import m1
import m2
import m3
import management
import recovery


PORT = 20443
OWNER = "managed-admin"
VIEWER = "managed-viewer-lab"
OPERATOR = "managed-policy-operator"
OWNER_PASSWORD = "fixture-admin ladder river sunrise 42"
OWNER_RECOVERED = "fixture-recovery temple linen valley 26"
VIEWER_INITIAL = "fixture-first cobalt lighthouse ribbon 13"
VIEWER_CHANGED = "fixture-second spruce parrot island 57"
VIEWER_RESET = "fixture-reset window comet zephyr 38"
OPERATOR_INITIAL = "fixture-delegation blue canyon meadow 62"
OPERATOR_CHANGED = "fixture-policy lantern bridge forest 79"
SECRET_WORDS = (OWNER_PASSWORD, OWNER_RECOVERED, VIEWER_INITIAL, VIEWER_CHANGED, VIEWER_RESET,
                OPERATOR_INITIAL, OPERATOR_CHANGED)
AUDIT_MINUTE = "2024-02-29T13:30"
AUDIT_TIMESTAMP = int(datetime.fromisoformat(AUDIT_MINUTE).replace(tzinfo=timezone.utc).timestamp())


class Fixture(console.Fixture):
    def __init__(self, binary, root, ips, *, hostname="radix.test", port=PORT):
        super().__init__(binary, root, ips)
        self.hostname = hostname
        self.port = port
        self.authority = f"{hostname}:{port}"
        self.origin = f"https://{self.authority}"
        self.private.extend(secret.encode() for secret in SECRET_WORDS)

    def initialize(self):
        super().initialize()
        self.generate_browser_certificate()
        self.operator_command("operator-bootstrap", OWNER, OWNER_PASSWORD)

    def generate_browser_certificate(self):
        extensions = self.root / "browser.ext"
        extensions.write_text(
            "basicConstraints=critical,CA:FALSE\n"
            "keyUsage=critical,digitalSignature\n"
            "extendedKeyUsage=serverAuth\n"
            f"subjectAltName=DNS:{self.hostname}\n"
            "subjectKeyIdentifier=hash\n"
            "authorityKeyIdentifier=keyid:always\n"
        )
        for arguments in (
            ("req", "-new", "-key", "server.key", "-subj", f"/CN={self.hostname}",
             "-out", "browser.csr"),
            ("x509", "-req", "-in", "browser.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
             "-days", "2", "-set_serial", "29", "-extfile", extensions.name,
             "-out", "browser.pem"),
        ):
            subprocess.run(["openssl", *arguments], cwd=self.root, check=True,
                           capture_output=True, timeout=10)

    def operator_command(self, command, username, password, *, expected=0):
        result = subprocess.run(
            [self.binary, command, "--database", self.path, "--username", username],
            input=(password + "\n").encode(), capture_output=True, timeout=12,
        )
        output = result.stdout + result.stderr
        assert not any(secret in output for secret in self.private)
        assert result.returncode == expected, (
            command, result.returncode, output.decode(errors="replace"),
        )

    def configure(self, mode, ca="other.pem"):
        super().configure(mode, ca)
        previous = f'[console]\norigins = ["{console.ORIGIN}"]\n'
        contents = self.config.read_text()
        assert contents.count(previous) == 1
        self.config.write_text(contents.replace(previous, self.console_settings()))

    def console_settings(self):
        bind = [self.endpoint(ip, self.port) for ip in self.ips]
        return f"""[console]
origins = [{json.dumps(self.origin)}]
bind = {json.dumps(bind)}
cert_file = "browser.pem"
key_file = "server.key"
rp_id = {json.dumps(self.hostname)}
"""

    @staticmethod
    def endpoint(ip, port):
        return f"[{ip}]:{port}" if ":" in ip else f"{ip}:{port}"


class BrowserFixture(Fixture):
    """Independently allocated listeners for Chromium's authentication check."""

    def __init__(self, binary, root):
        local = "127.0.0.1"
        with ExitStack() as stack:
            ports = []
            for kind in (socket.SOCK_DGRAM, socket.SOCK_DGRAM, socket.SOCK_STREAM):
                peer = stack.enter_context(closing(socket.socket(socket.AF_INET, kind)))
                peer.bind((local, 0))
                ports.append(peer.getsockname()[1])
        self.auth_port, self.accounting_port, https_port = ports
        super().__init__(binary, root, [local], hostname="localhost", port=https_port)

    def initialize(self):
        management.fixtures(self.root)
        self.generate_browser_certificate()
        with self.service():
            pass
        self.operator_command("operator-bootstrap", OWNER, OWNER_PASSWORD)

    def configure(self, _mode, _ca=None):
        ip = self.ips[0]
        self.config.write_text(f"""database = "test.db"
auth_bind = ["{self.endpoint(ip, self.auth_port)}"]
acct_bind = ["{self.endpoint(ip, self.accounting_port)}"]
[[nas]]
id = "lab"
enabled = true
endpoints = ["{ip}"]
secret_env = "RADIX_TEST_SECRET"
{self.console_settings()}""")


class ConsoleConnection(http.client.HTTPSConnection):
    def __init__(self, fixture, ip):
        self.ip = ip
        context = ssl.create_default_context(cafile=fixture.root / "ca.pem")
        super().__init__(fixture.hostname, fixture.port, timeout=6, context=context)

    def connect(self):
        with closing(socket.create_connection((self.ip, self.port), self.timeout)) as peer:
            self.sock = self._context.wrap_socket(peer, server_hostname=self.host)


class Client:
    def __init__(self, fixture, ip):
        self.fixture = fixture
        self.ip = ip
        self.cookie = None
        self.preference = None
        self.csrf = None

    def request_raw(self, path, *, expect=200):
        headers = {}
        cookies = "; ".join(value for value in (self.cookie, self.preference) if value)
        if cookies:
            headers["Cookie"] = cookies
        with closing(ConsoleConnection(self.fixture, self.ip)) as connection:
            connection.request("GET", path, None, headers)
            response = connection.getresponse()
            payload = response.read()
        assert response.status == expect, ("GET", path, response.status, expect)
        return response.headers, payload

    def request(self, path, *, form=None, json_body=None, expect=200, origin=True, headers=None):
        headers = dict(headers or {})
        cookies = "; ".join(value for value in (self.cookie, self.preference) if value)
        if cookies:
            headers["Cookie"] = cookies
        assert form is None or json_body is None
        method = "GET" if form is None and json_body is None else "POST"
        if origin is True:
            origin = self.fixture.origin
        if method == "POST" and origin:
            headers["Origin"] = origin
        body = None
        if form is not None:
            headers["Content-Type"] = "application/x-www-form-urlencoded"
            body = urlencode(form).encode()
        elif json_body is not None:
            headers["Content-Type"] = "application/json"
            body = json.dumps(json_body).encode()

        with closing(ConsoleConnection(self.fixture, self.ip)) as connection:
            connection.request(method, path, body, headers)
            response = connection.getresponse()
            payload = response.read()
        permitted = (expect,) if isinstance(expect, int) else expect
        assert response.status in permitted, (method, path, response.status, expect)
        assert all(secret.encode() not in payload for secret in SECRET_WORDS)
        for cookie in response.headers.get_all("Set-Cookie", []):
            assert all(value in cookie for value in ("Secure", "HttpOnly", "Path=/"))
            if cookie.startswith("__Host-radix-preferences="):
                self.preference = cookie.split(";", 1)[0]
            else:
                assert cookie.startswith(f"__Host-radix-console-{self.fixture.port}=")
                assert "SameSite=Strict" in cookie
                self.cookie = None if "Max-Age=0" in cookie else cookie.split(";", 1)[0]
        if response.headers.get("Content-Type", "").startswith(("text/html", "application/json")):
            assert response.headers["Cache-Control"] == "no-store"
        return response.headers, payload.decode(errors="strict")

    def login(self, username, password, *, expect=303):
        _, page = self.request("/console/login")
        csrf = console.field(page, "csrf")
        original = self.cookie
        response, body = self.request(
            "/console/login", form={"csrf": csrf, "username": username, "password": password},
            expect=expect,
        )
        if expect == 303:
            assert self.cookie and self.cookie != original
            location = response["Location"]
            assert location in ("/console/", "/console/account"), location
            _, page = self.request(location)
            self.csrf = console.field(page, "csrf")
            assert self.csrf != csrf
        return response, body

    def post(self, path, *, expect=303, **fields):
        return self.request(path, form={"csrf": self.csrf, **fields}, expect=expect)

    def review(self, page, **fields):
        _, body = self.post(f"/console/{page}/review", expect=200, **fields)
        return console.field(body, "confirmation")

    def apply(self, page, confirmation, *, expect=200):
        return self.post(f"/console/{page}/apply", confirmation=confirmation, expect=expect)


def account(db, username):
    return db.execute(
        """SELECT b.operator_id, b.revision, o.role, o.enabled, b.must_change_password, b.password_hash
           FROM browser_operators b JOIN local_operators o ON o.id=b.operator_id
           WHERE b.username=?""",
        (username,),
    ).fetchone()


def test_isolation(fixture, operator, ip):
    operator.request("/console/", expect=303)
    _, password_page = operator.request("/console/login")
    assert 'name="username"' in password_page and 'type="password"' in password_page

    # The browser and machine interfaces retain separate authentication credentials.
    _, rejected = operator.request(
        management.GET, json_body={"device": m3.DEVICE}, expect=(400, 403, 404),
        headers={"Authorization": f"Bearer {m3.ADMIN.hex()}"},
    )
    assert "policy_version" not in rejected
    fixture.post(ip, management.GET, {"device": m3.DEVICE}, expected=200)

    lifecycle = {
        "csrf": console.field(password_page, "csrf"),
        "username": OWNER,
        "password": OWNER_PASSWORD,
    }
    for origin in (None, "https://outside.example"):
        operator.request("/console/login", form=lifecycle, origin=origin, expect=403)
    operator.request("/console/login", form=dict(lifecycle, csrf="0" * 64), expect=403)


def test_passkey_discovery(fixture, ip):
    anonymous = Client(fixture, ip)
    _, page = anonymous.request("/console/login")
    csrf = console.field(page, "csrf")

    def begin(username):
        _, encoded = anonymous.request(
            "/console/passkeys/login/begin", json_body={"csrf": csrf, "username": username},
        )
        challenge = json.loads(encoded)
        assert challenge["publicKey"]["userVerification"] == "required"
        assert challenge["publicKey"]["allowCredentials"]
        assert len(challenge["challenge_id"]) == 64
        return challenge

    without_key = begin(OWNER)
    unknown = begin("not-an-operator")
    assert unknown["challenge_id"] != without_key["challenge_id"]
    repeated = begin("not-an-operator")
    assert unknown["publicKey"]["allowCredentials"] == repeated["publicKey"]["allowCredentials"]
    anonymous.request(
        "/console/passkeys/login/begin", json_body={"csrf": csrf, "username": OWNER},
        origin="https://outside.example", expect=403,
    )
    anonymous.request(
        "/console/passkeys/register/begin",
        json_body={"csrf": csrf, "password": OWNER_PASSWORD, "label": "Synthetic authenticator"},
        expect=(303, 403),
    )


def test_login_recovery(fixture, db, ip, stale, old_csrf):
    """A pending page can recover, but cannot authorize a login or another action."""
    form = {"csrf": old_csrf, "username": OWNER, "password": OWNER_RECOVERED}
    # Structurally valid test input, never a real assertion. Login state must
    # be checked before attempting to finish an authentication ceremony.
    passkey = {
        "begin": {"csrf": old_csrf, "username": OWNER},
        "finish": {"csrf": old_csrf, "challenge_id": "0" * 64, "credential": {
            "id": "AA", "rawId": "AA", "type": "public-key",
            "response": {"authenticatorData": "AA", "clientDataJSON": "AA", "signature": "AA"},
        }},
    }

    def check_recovery(client, status):
        cookie = client.cookie
        version = db.execute("PRAGMA data_version").fetchone()
        for origin in (None, "https://outside.example"):
            client.request("/console/login", origin=origin, form=form, expect=403)
        for step, payload in passkey.items():
            path = f"/console/passkeys/login/{step}"
            client.request(path, json_body=payload, origin="https://outside.example", expect=403)
            headers, body = client.request(path, json_body=payload, expect=409)
            assert headers["Content-Type"].startswith("application/json")
            assert json.loads(body) == {"login": status}
            assert "Set-Cookie" not in headers
        for fields in (form, dict(form, username="unknown-operator", password="invalid")):
            headers, _ = client.request("/console/login", form=fields, expect=303)
            if status == "authenticated":
                assert headers["Location"] == "/console/" and "Set-Cookie" not in headers
                assert client.cookie == cookie
            else:
                assert headers["Location"] == "/console/login"
        # The recovery response is restricted to sign-in routes.
        client.request("/console/logout", form={"csrf": old_csrf}, expect=403)
        client.request("/console/passkeys/register/begin", expect=403, json_body={
            "csrf": old_csrf, "password": OWNER_RECOVERED, "label": "Unused fixture",
        })
        assert db.execute("PRAGMA data_version").fetchone() == version

    check_recovery(stale, "expired")
    stale_cookie = stale.cookie
    refreshed = console.login_state(stale)
    assert stale.cookie != stale_cookie and refreshed["csrf"] != old_csrf
    missing = Client(fixture, ip)
    check_recovery(missing, "expired")
    # A state fetch bootstraps a missing page. Rechecks preserve the pending
    # cookie and match the CSRF in the ordinary form.
    first = console.login_state(missing)
    cookie = missing.cookie
    again = console.login_state(missing)
    assert missing.cookie == cookie and first["csrf"] == again["csrf"] != old_csrf
    assert again["expires_in_ms"] <= first["expires_in_ms"]
    _, page = missing.request("/console/login")
    assert console.field(page, "csrf") == first["csrf"] and missing.cookie == cookie
    version = db.execute("PRAGMA data_version").fetchone()
    _, retry = missing.request("/console/login", form=form, expect=403)
    assert console.field(retry, "csrf") == first["csrf"] and 'name="username"' in retry
    for step, payload in passkey.items():
        missing.request(f"/console/passkeys/login/{step}", json_body=payload, expect=403)
    assert db.execute("PRAGMA data_version").fetchone() == version
    headers, _ = missing.request("/console/login", form=dict(form, csrf=first["csrf"]), expect=303)
    assert headers["Location"] == "/console/" and missing.cookie != cookie
    console.login_state(missing, signed_in=True)
    check_recovery(missing, "authenticated")

    # Nine pending pages share one client IP. Rechecking the first protects
    # it from eviction, leaving the second as the oldest unused form.
    oldest = Client(fixture, ip)
    _, page = oldest.request("/console/login")
    unused = dict(form, csrf=console.field(page, "csrf"))
    for _ in range(6):
        Client(fixture, ip).request("/console/login")
    assert console.login_state(stale)["csrf"] == refreshed["csrf"]
    Client(fixture, ip).request("/console/login")
    headers, _ = oldest.request("/console/login", form=unused, expect=303)
    assert headers["Location"] == "/console/login"
    headers, _ = stale.request("/console/login", form=dict(form, csrf=refreshed["csrf"]), expect=303)
    assert headers["Location"] == "/console/"
    console.login_state(stale, signed_in=True)
    console.login_state(missing, signed_in=True)
    _, home = missing.request("/console/")
    missing.request("/console/logout", form={"csrf": console.field(home, "csrf")}, expect=303)


def test_preferences(fixture, ip):
    visitor = Client(fixture, ip)
    _, page = visitor.request("/console/login", headers={"Accept-Language": "zh-CN, en;q=0.8"})
    assert '<html lang="zh-CN" data-theme="system">' in page and "<h1" in page and "登录" in page
    response, _ = visitor.request("/console/preferences?locale=en&theme=dark&next=%2Fconsole%2Flogin",
                                  expect=303)
    assert response["Location"] == "/console/login"
    _, page = visitor.request(response["Location"], headers={"Accept-Language": "zh-CN"})
    assert '<html lang="en" data-theme="dark">' in page and "Sign in" in page


def test_login_throttle(fixture, ip):
    visitor = Client(fixture, ip)
    _, page = visitor.request("/console/login")
    fields = {"csrf": console.field(page, "csrf"), "username": "bounded-unknown-operator",
              "password": VIEWER_INITIAL}
    for _ in range(8):
        visitor.request("/console/login", form=fields, expect=403)
    visitor.request("/console/login", form=fields, expect=429)


def test_delegated_access(fixture, db, ip):
    admin = Client(fixture, ip)
    admin.login(OWNER, OWNER_RECOVERED)

    def assign(username, role, *, enabled="true", expect=303, **capabilities):
        operator_id, revision, *_ = account(db, username)
        return admin.post("/console/operators/access", expect=expect, operator=operator_id,
                          revision=revision, role=role, enabled=enabled,
                          access_profile="custom", **capabilities)

    # A Viewer can receive optional read capabilities. A Viewer cannot receive
    # an ability that changes a device's access.
    before = account(db, VIEWER)
    assign(VIEWER, "viewer", cap_change_policy="on", expect=400)
    assert account(db, VIEWER) == before
    assign(VIEWER, "viewer", cap_diagnostics="on")
    admin.post("/console/operators/create", username=OPERATOR, role="operator",
               password=OPERATOR_INITIAL, password_confirm=OPERATOR_INITIAL,
               access_profile="custom", cap_audit="on", cap_change_policy="on")

    viewer = Client(fixture, ip)
    operator = Client(fixture, ip)

    def switch_operator(**capabilities):
        assign(OPERATOR, "operator", **capabilities)
        reply, _ = operator.request("/console/", expect=303)
        assert reply["Location"] == "/console/login"
        operator.login(OPERATOR, OPERATOR_CHANGED)

    for client, name, temporary, replacement in (
        (viewer, VIEWER, VIEWER_RESET, VIEWER_CHANGED),
        (operator, OPERATOR, OPERATOR_INITIAL, OPERATOR_CHANGED),
    ):
        reply, _ = client.login(name, temporary)
        assert reply["Location"] == "/console/account"
        reply, _ = client.request("/console/audit", expect=303)
        assert reply["Location"] == "/console/account"
        client.post("/console/account/password", current_password=temporary,
                    password=replacement, password_confirm=replacement)
        client.login(name, replacement)

    audit_marker = "synthetic-delegated-audit-marker"
    with db:
        db.execute("""INSERT INTO audit_logs (actor, action, target_id, reason, created_at)
                      VALUES ('fixture', 'operator_access_changed', ?, 'synthetic fixture', ?)""",
                   (audit_marker, AUDIT_TIMESTAMP))

    _, viewer_home = viewer.request("/console/")
    assert 'href="/console/diagnostics"' in viewer_home
    assert 'href="/console/audit"' not in viewer_home and audit_marker not in viewer_home
    assert 'href="/console/operators"' not in viewer_home
    assert 'href="/console/account"' in viewer_home
    viewer_sidebar = viewer_home.split('<aside class="rx-sidebar"', 1)[1].split("</aside>", 1)[0]
    viewer_header = viewer_home.split('<header class="rx-top">', 1)[1].split("</header>", 1)[0]
    assert 'href="/console/account"' not in viewer_sidebar
    assert 'href="/console/account"' in viewer_header
    assert "Recent operator activity" not in viewer_home
    audit_query = {"from": AUDIT_MINUTE, "to": AUDIT_MINUTE, "limit": 5}
    filtered_audit = f"/console/audit?{urlencode(audit_query)}"
    viewer.request(filtered_audit, expect=403)
    _, diagnostics = viewer.post("/console/diagnostics", address=m2.PREFIX, limit=20, expect=200)
    assert "2 matching grants returned" in diagnostics

    _, operator_home = operator.request("/console/")
    assert 'href="/console/audit"' in operator_home and audit_marker in operator_home
    assert 'href="/console/diagnostics"' not in operator_home
    assert "data-access-event" not in operator_home
    assert "data-access-toggle" not in operator_home and "data-access-filters" not in operator_home
    assert "VLAN 10" not in operator_home and "VLAN 20" not in operator_home
    device_url = f"/console/devices?device={m3.DEVICE}"
    _, restricted = operator.request(device_url)
    assert 'data-device-state="expiring"' in restricted
    assert "data-device-history" not in restricted and "2001:db8:" not in restricted
    assert 'href="/console/operators"' not in operator_home
    operator_header = operator_home.split('<header class="rx-top">', 1)[1].split("</header>", 1)[0]
    assert 'href="/console/account"' in operator_header
    _, audit = operator.request(filtered_audit)
    assert audit_marker in audit
    operator.request("/console/diagnostics", expect=403)
    operator.request("/console/diagnostics?event=1", expect=403)
    operator.post("/console/diagnostics", address=m2.PREFIX, limit=20, expect=403)
    operator.request("/console/operators", expect=403)
    operator.post("/console/operators/create", username="forbidden-delegation", role="viewer",
                  password=OPERATOR_INITIAL, password_confirm=OPERATOR_INITIAL, expect=403)
    assert account(db, "forbidden-delegation") is None

    policy = f"/console/policies?device={m3.DEVICE}"
    _, read_only_policy = viewer.request(policy)
    assert 'action="/console/policies/review"' not in read_only_policy
    _, writable_policy = operator.request(policy)
    assert 'action="/console/policies/review"' in writable_policy
    assert console.policy_rows(db) == (10, 1)
    proposal = dict(device=m3.DEVICE, expected_version=1, vlan=30)
    viewer.post("/console/policies/review", expect=403, **proposal)
    invitation = dict(device=console.NEW_DEVICE, csr_sha256="ab" * 32, ttl_secs=600)
    revocation = dict(device=m3.DEVICE, reason="retired")
    for page, fields in (("credentials", invitation), ("enforcement", revocation)):
        _, read_only = operator.request(f"/console/{page}?device={fields['device']}")
        assert f'action="/console/{page}/review"' not in read_only
        operator.post(f"/console/{page}/review", expect=403, **fields)
        operator.apply(page, "0" * 64, expect=403)
    confirmation = operator.review("policies", **proposal)
    viewer.apply("policies", confirmation, expect=403)
    assert console.policy_rows(db) == (10, 1)

    # A rolled-back permission update leaves the existing session and pending
    # review usable. A committed update invalidates both.
    before = account(db, OPERATOR)
    with console.injected_failure(db, "INSERT ON audit_logs"):
        assign(OPERATOR, "operator", cap_diagnostics="on", expect=503)
        assert account(db, OPERATOR) == before
        operator.request("/console/audit")
    operator.apply("policies", confirmation, expect=303)
    assert console.policy_rows(db) == (30, 2)

    proposal.update(expected_version=2, vlan=31)
    stale = operator.review("policies", **proposal)
    assign(OPERATOR, "operator", cap_diagnostics="on")
    after = account(db, OPERATOR)
    assert after[1] == before[1] + 1 and after[-1] == before[-1]
    reply, _ = operator.apply("policies", stale, expect=303)
    assert reply["Location"] == "/console/login"
    operator.login(OPERATOR, OPERATOR_CHANGED)
    operator.request("/console/audit", expect=403)
    operator.request("/console/diagnostics")
    operator.apply("policies", stale, expect=403)
    operator.post("/console/policies/review", expect=403, **proposal)
    assert console.policy_rows(db) == (30, 2)
    viewer.request("/console/diagnostics")

    switch_operator(cap_change_policy="on")
    operator.apply("policies", stale, expect=409)
    operator.apply("policies", operator.review("policies", **proposal), expect=303)
    assert console.policy_rows(db) == (31, 3)

    switch_operator(cap_issue_invitation="on")
    operator.post("/console/enforcement/review", expect=403, **revocation)
    invitation_review = operator.review("credentials", **invitation)
    console.invitation_token(fixture, operator, invitation_review)
    operator_id = account(db, OPERATOR)[0]
    issued = db.execute("SELECT device_id, csr_hash, actor FROM enrollment_invitations").fetchall()
    assert issued == [(console.NEW_DEVICE, bytes.fromhex(invitation["csr_sha256"]), operator_id)]
    operator.apply("credentials", invitation_review, expect=409)

    switch_operator(cap_revoke_device="on")
    operator.post("/console/credentials/review", expect=403, **invitation)
    revoke_review = operator.review("enforcement", **revocation)
    operator.apply("enforcement", revoke_review, expect=303)
    statuses = db.execute("SELECT id, status FROM devices WHERE id IN (?, 'b')", (m3.DEVICE,))
    assert dict(statuses) == {m3.DEVICE: "disabled", "b": "active"}
    assert db.execute("SELECT count(*) FROM revocation_outbox").fetchone() == (2,)
    operator.apply("enforcement", revoke_review, expect=409)
    # Retirement removes work for this device, even though its previous
    # successful authentication and unclosed session remain visible.
    for reader in (admin, viewer):
        _, current = reader.request(device_url)
        assert 'data-device-state="disabled"' in current
        assert "Last successful authentication" in current and "VLAN 10" in current
        assert "data-device-history" in current and "data-valid-count" in current
        assert ("This device was retired." in current) == (reader is admin)
        _, retired_policy = reader.request(policy)
        assert 'data-device-state="disabled"' in retired_policy
        assert 'action="/console/policies/review"' not in retired_policy
        _, attention = reader.request("/console/devices?status=attention")
        assert "Lobby kiosk" not in attention and 'data-device-state="expiring"' in attention

    assign(OPERATOR, "operator", enabled="false", cap_revoke_device="on")
    reply, _ = operator.request(policy, expect=303)
    assert reply["Location"] == "/console/login"
    operator.login(OPERATOR, OPERATOR_CHANGED, expect=403)


def restore_candidates(db, root, target):
    expected = recovery.checkpoint(db)
    current = root / "current.db"
    recovery.backup(db, current)
    # Isolate one mismatch per copy. The audit log, account revision and
    # revocations remain current, and both copies pass SQLite checks.
    for name, statement, args in (
        ("extra-audit", """UPDATE browser_operators SET capabilities=3
                           WHERE username=? AND access_level='viewer' AND capabilities=1""", (VIEWER,)),
        ("missing-invite", "DELETE FROM enrollment_invitations WHERE device_id=?", (console.NEW_DEVICE,)),
    ):
        candidate = root / f"{name}.db"
        recovery.backup(db, candidate)
        with closing(sqlite3.connect(candidate)) as altered:
            altered.execute("PRAGMA foreign_keys=ON")
            with altered:
                assert altered.execute(statement, args).rowcount == 1
            assert altered.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
            assert not altered.execute("PRAGMA foreign_key_check").fetchall()
            assert m3.snapshot(altered) == m3.snapshot(db)
        assert not recovery.restore(candidate, target, expected) and not target.exists()
    assert recovery.restore(current, target, expected)
    assert recovery.checkpoint(db) == expected


def test_restored_access(fixture):
    root = fixture.root / "restored"
    root.mkdir(mode=0o700)
    restored = Fixture(fixture.binary, root, fixture.ips)
    with closing(sqlite3.connect(fixture.path.as_uri() + "?mode=ro", uri=True)) as db:
        restore_candidates(db, root, restored.path)
    for name in ("radix.toml", "ca.pem", "ca.key", "other.pem", "server.pem",
                 "server.key", "browser.pem"):
        shutil.copy(fixture.root / name, root)
    with restored.service() as db:
        for ip in restored.ips:
            viewer = Client(restored, ip)
            viewer.login(VIEWER, VIEWER_CHANGED)
            viewer.request("/console/diagnostics")
            viewer.request("/console/audit", expect=403)
            Client(restored, ip).login(OPERATOR, OPERATOR_CHANGED, expect=403)
            admin = Client(restored, ip)
            admin.login(OWNER, OWNER_RECOVERED)
            admin.request("/console/audit")
        assert db.execute("SELECT count(*) FROM revocation_outbox").fetchone() == (2,)
        assert db.execute("SELECT device_id FROM enrollment_invitations").fetchall() == [(console.NEW_DEVICE,)]
    print("Restore rejected extra audit access and a missing invitation. Operator roles preserved.", fixture.ips)


def pagination_link(page, relation):
    for attributes in re.findall(r"<a\b([^>]+)>", page):
        link = dict(re.findall(r'([\w-]+)="([^"]+)"', attributes))
        if link.get("rel") == relation:
            return unescape(link["href"])
    return None


def access_link(page, attribute, value=None):
    for attributes in re.findall(r"<a\b([^>]+)>", page):
        if attribute not in attributes:
            continue
        href = re.search(r'\bhref="([^"]+)"', attributes)
        if href is not None:
            url = unescape(href[1])
            if value is None or parse_qs(urlsplit(url).query).get("event") == [str(value)]:
                return url
    raise AssertionError((attribute, value))


def test_access_ticket(admin, viewer, db, trace_id):
    device = m3.DEVICE
    device_url = "/console/devices?" + urlencode({"device": device})
    route = "/console/devices/profile"
    profile = dict(device=device, name="Lobby kiosk", kind="Kiosk", version=0, back=device_url)
    viewer.post(route, expect=403, **profile)
    _, unnamed = admin.request(device_url)
    assert "Lobby kiosk" not in unnamed
    with console.injected_failure(db, "INSERT ON audit_logs", "WHEN NEW.action = 'device_profile_updated'"):
        admin.post(route, expect=503, **profile)
        assert db.execute("SELECT count(*) FROM device_profiles WHERE device_id=?", (device,)).fetchone() == (0,)
    headers, _ = admin.post(route, **profile)
    assert headers["Location"] == device_url
    admin.post(route, expect=409, **dict(profile, name="Stale name"))
    _, search = admin.request("/console/devices?" + urlencode({"q": "Kiosk"}))
    assert "Lobby kiosk" in search and "Stale name" not in search
    admin.request("/console/devices?status=denied", expect=400)
    admin.request("/console/diagnostics?status=attention", expect=400)

    accepted_time, switch = db.execute(
        "SELECT created_at,nas_id FROM auth_traces WHERE id=?", (trace_id,),
    ).fetchone()
    minute = datetime.fromtimestamp(accepted_time, timezone.utc).strftime("%Y-%m-%dT%H:%M")
    with db:
        denied = db.execute(
            """INSERT INTO auth_traces (nas_id,family,identifier,decision,eap,framed_count,mode,created_at)
               VALUES (?,4,12,'reject_revoked',1,0,'preferred',?)""", (switch, accepted_time),
        ).lastrowid
    headers, _ = admin.request("/", expect=303)
    assert headers["Location"] == "/console/"
    _, home = admin.request(headers["Location"])
    assert 'data-access-filters' in home and 'id="access-nas"' in home
    assert f'data-access-toggle="{denied}"' in home
    home_record = access_link(home, "data-access-event", denied)
    _, denied_detail = admin.request(home_record)
    assert "revoked" in denied_detail.lower()
    assert "data-access-device" not in denied_detail.split('data-access-filters', 1)[0]

    filters = dict(range="custom", **{"from": minute}, to=minute, nas=switch)
    query = "/console/diagnostics?" + urlencode(filters)
    _, records = admin.request(query)
    assert access_link(records, "data-access-event", denied)
    accepted = access_link(records, "data-access-event", trace_id)
    _, accepted_detail = admin.request(accepted)
    _, named_device = admin.request(access_link(accepted_detail, "data-access-device"))
    assert "Lobby kiosk" in named_device and "Kiosk" in named_device
    assert "VLAN 10" in named_device
    assert all(marker in named_device for marker in (
        'rx-device-grid', 'list="device-kinds"', 'Last successful authentication', 'Latest recorded session',
        'data-device-state="expiring"', 'data-current-device', 'data-device-history',
    ))
    _, sessions = admin.request("/console/sessions?q=Kiosk")
    assert "Lobby kiosk" in sessions and str(trace_id) in sessions
    assert all(name not in parse_qs(urlsplit(accepted).query) for name in ("address", "ip"))

    admin.request(query + "&event=9223372036854775807", expect=404)
    admin.request("/console/diagnostics?range=custom&from=" + minute, expect=400)
    _, empty = admin.request("/console/diagnostics?" + urlencode(dict(filters, nas="other-switch")))
    assert "data-access-event" not in empty
    # A malformed or missing record does not break the saved time and switch search.
    _, retried = admin.request(query)
    assert access_link(retried, "data-access-event", denied)


def test_record_pagination(fixture, db, ip, trace_ids):
    admin = Client(fixture, ip)
    admin.login(OWNER, OWNER_RECOVERED)
    target = "pagination-audit-target"
    action = "operator_access_changed"

    def log(event, audit_action=action, audit_target=target, *, second=0):
        with db:
            return db.execute("""INSERT INTO audit_logs (actor, action, target_id, reason, created_at)
                                 VALUES ('fixture', ?, ?, ?, ?)""",
                              (audit_action, audit_target, event, AUDIT_TIMESTAMP + second)).lastrowid

    for event, second in (("pagination-oldest", 0), ("pagination-middle", 30),
                          ("pagination-newest", 59)):
        log(event, second=second)
    log("pagination-other-action", "operator_signed_in")
    log("pagination-other-target", audit_target="unrelated-audit-target")
    log("pagination-before-start", second=-1)
    log("pagination-after-end", second=60)
    criteria = {"q": target, "action": action, "from": AUDIT_MINUTE, "to": AUDIT_MINUTE, "limit": "1"}

    def audit_url(filters):
        return "/console/audit?" + urlencode(filters)

    def follow_audit_page(link):
        target, fragment = urldefrag(link)
        assert fragment == "audit-results"
        return admin.request(target)

    audit = audit_url(criteria)
    admin.request(f"{audit}&page=0", expect=400)
    admin.request(f"{audit}&snapshot=0", expect=400)
    for invalid in ({"from": "2024-02-30T13:30"}, {"to": "2024-02-29T24:00"},
                    {"from": AUDIT_MINUTE + "Z"}, {"from": "2024-02-29T13:31"}):
        admin.request(audit_url(criteria | invalid), expect=400)
    _, lower_bound = admin.request(audit_url(criteria | {"to": "", "limit": 10}))
    assert "pagination-after-end" in lower_bound and "pagination-before-start" not in lower_bound
    _, upper_bound = admin.request(audit_url(criteria | {"from": "", "limit": 10}))
    assert "pagination-before-start" in upper_bound and "pagination-after-end" not in upper_bound

    _, first = admin.request(audit)
    assert "pagination-newest" in first
    for excluded in ("pagination-middle", "pagination-oldest", "pagination-other-action",
                     "pagination-other-target", "pagination-before-start", "pagination-after-end"):
        assert excluded not in first
    assert pagination_link(first, "prev") is None

    next_page = pagination_link(first, "next")
    assert next_page
    destination = urlsplit(next_page)
    assert destination.path == "/console/audit" and not destination.netloc
    arguments = parse_qs(destination.query)
    snapshot, = arguments.pop("snapshot")
    assert int(snapshot) > 0
    expected = {key: [value] for key, value in criteria.items()}
    assert arguments == (expected | {"page": ["2"]})

    assert log("pagination-concurrent", second=15) > int(snapshot)
    _, second = follow_audit_page(next_page)
    assert "pagination-middle" in second
    assert "pagination-newest" not in second and "pagination-concurrent" not in second
    previous = pagination_link(second, "prev")
    assert previous and parse_qs(urlsplit(previous).query) == (
        expected | {"page": ["1"], "snapshot": [snapshot]}
    )
    _, previous_page = follow_audit_page(previous)
    assert "pagination-newest" in previous_page and "pagination-concurrent" not in previous_page
    last_page = pagination_link(second, "next")
    assert last_page
    _, last = follow_audit_page(last_page)
    assert "pagination-oldest" in last and "pagination-middle" not in last
    assert pagination_link(last, "next") is None
    _, fresh = admin.request(audit)
    assert "pagination-concurrent" in fresh and "pagination-newest" not in fresh

    device_names = [f"pagination-device-{suffix}" for suffix in ("a", "b", "c")]
    with db:
        db.executemany("INSERT INTO devices VALUES (?,'b','active')",
                       [(name,) for name in device_names])
    _, first_list = admin.request("/console/devices?q=pagination-device&status=attention&limit=1")
    devices_next = pagination_link(first_list, "next")
    assert devices_next and "pagination-device-a" in first_list and "pagination-device-b" not in first_list
    assert parse_qs(urlsplit(devices_next).query)["page"] == ["2"]
    assert parse_qs(urlsplit(devices_next).query)["status"] == ["attention"]
    _, second_list = admin.request(devices_next)
    detail = next((unescape(href) for href in re.findall(r'\bhref="([^"]+)"', second_list)
                   if parse_qs(urlsplit(unescape(href)).query).get("device") == ["pagination-device-b"]), None)
    assert detail and "pagination-device-a" not in second_list
    _, device = admin.request(detail)
    assert "Device details" in device
    returned = console.back_link(device)
    assert urlsplit(returned).path == "/console/devices"
    assert parse_qs(urlsplit(returned).query) == parse_qs(urlsplit(devices_next).query)
    _, returned_list = admin.request(returned)
    assert "pagination-device-b" in returned_list and "pagination-device-a" not in returned_list

    policy_device = device_names[0]
    with db:
        db.execute("INSERT INTO device_policies VALUES (?,20,102)", (policy_device,))
        db.executemany("INSERT INTO policy_history VALUES (?,?,?)", [
            (policy_device, version, 20 if version == 102 else 10)
            for version in range(1, 103)
        ])
    history = "/console/policies?" + urlencode({"device": policy_device, "limit": 1, "page": 102})
    _, oldest_policy = admin.request(history)
    assert 'name="restore_version" value="1"' in oldest_policy
    _, review = admin.post("/console/policies/review", expect=200, device=policy_device,
                           expected_version=102, restore_version=1, back=history)
    assert parse_qs(urlsplit(console.back_link(review)).query)["page"] == ["102"]
    admin.post("/console/policies/apply", confirmation=console.field(review, "confirmation"),
               back=history)
    assert db.execute("SELECT vlan_id, policy_version FROM device_policies WHERE device_id=?",
                      (policy_device,)).fetchone() == (10, 103)

    traces = sorted(map(int, trace_ids), reverse=True)
    fields = dict(address=m2.PREFIX, limit=1)
    _, first_diagnostics = admin.post("/console/diagnostics", expect=200, **fields)
    assert re.findall(r'<code class="rx-code">#(\d+)</code>', first_diagnostics) == [str(traces[0])]
    pager = next(((attrs, body) for attrs, body in
                  re.findall(r"<form\b([^>]*)>(.*?)</form>", first_diagnostics, flags=re.S)
                  if 'data-page-direction="next"' in body), None)
    assert pager and 'method="post"' in pager[0] and 'action="/console/diagnostics"' in pager[0]
    assert re.search(r'<button\b(?=[^>]*\bname="page")(?=[^>]*\bvalue="2")'
                     r'(?=[^>]*data-page-direction="next")[^>]*>', pager[1])
    next_form = {name: unescape(value) for name, value in
                 re.findall(r'<input type="hidden" name="([^"]+)" value="([^"]*)"', pager[1])}
    assert next_form["address"] == m2.PREFIX and next_form["limit"] == "1"
    assert next_form["csrf"] == admin.csrf
    for href in re.findall(r'\bhref="([^"]+)"', first_diagnostics):
        location = unescape(href)
        assert m2.PREFIX not in location and "address" not in parse_qs(urlsplit(location).query)
    _, second_diagnostics = admin.request("/console/diagnostics", form=dict(next_form, page=2))
    assert re.findall(r'<code class="rx-code">#(\d+)</code>', second_diagnostics) == [str(traces[1])]


def exercise(fixture):
    fixture.initialize()
    fixture.operator_command("operator-bootstrap", OWNER, VIEWER_INITIAL, expected=1)
    with fixture.service() as db:
        trace_ids, _ = fixture.observe_sessions(db)
        for ip in fixture.ips:
            operator = Client(fixture, ip)
            test_isolation(fixture, operator, ip)
            operator.login(OWNER, OWNER_PASSWORD)
            _, listing = operator.request("/console/operators")
            assert OWNER in listing and "viewer" in listing
            admin_sidebar = listing.split('<aside class="rx-sidebar"', 1)[1].split("</aside>", 1)[0]
            admin_header = listing.split('<header class="rx-top">', 1)[1].split("</header>", 1)[0]
            assert 'href="/console/operators"' in admin_sidebar
            assert 'href="/console/account"' not in admin_sidebar
            assert 'href="/console/account"' in admin_header
            for path, content_type, signature in (
                ("/console/assets/logo.svg", "image/svg+xml", b"<svg"),
                ("/console/assets/favicon.svg", "image/svg+xml", b"<svg"),
                ("/console/assets/favicon.ico", "image/x-icon", b"\x00\x00\x01\x00"),
                ("/favicon.ico", "image/x-icon", b"\x00\x00\x01\x00"),
                ("/console/assets/icon-32.png", "image/png", b"\x89PNG"),
                ("/console/assets/apple-touch-icon.png", "image/png", b"\x89PNG"),
                ("/apple-touch-icon.png", "image/png", b"\x89PNG"),
                ("/console/assets/icon-192.png", "image/png", b"\x89PNG"),
                ("/console/assets/icon-512.png", "image/png", b"\x89PNG"),
                ("/console/assets/icon-maskable-512.png", "image/png", b"\x89PNG"),
                ("/console/assets/site.webmanifest", "application/manifest+json", b'"Radix Console"'),
            ):
                asset_headers, asset_body = operator.request_raw(path)
                assert asset_headers["Content-Type"].startswith(content_type), (path, asset_headers["Content-Type"])
                assert signature in asset_body, path
            for route, title in console.PAGES.items():
                _, view = operator.request(f"/console/{route}")
                assert f"<h1>{title}</h1>" in view, route
                if route == "devices":
                    assert m3.DEVICE in view
        test_preferences(fixture, fixture.ips[0])
        test_passkey_discovery(fixture, fixture.ips[0])

        ip = fixture.ips[0]
        admin = Client(fixture, ip)
        admin.login(OWNER, OWNER_PASSWORD)
        fields = dict(username=VIEWER, role="viewer", password=VIEWER_INITIAL,
                      password_confirm=VIEWER_INITIAL)
        with console.injected_failure(db, "INSERT ON audit_logs"):
            _, error = admin.post("/console/operators/create", expect=503, **fields)
            assert console.back_link(error) == "/console/operators"
            assert account(db, VIEWER) is None
        admin.post("/console/operators/create", **fields)
        operator_id, revision, role, enabled, must_change, encoded = account(db, VIEWER)
        assert role == "viewer" and enabled and must_change and encoded.startswith("$argon2id$")

        viewer = Client(fixture, ip)
        headers, _ = viewer.login(VIEWER, VIEWER_INITIAL)
        assert headers["Location"] == "/console/account"
        _, blocked = viewer.request("/console/", expect=303)
        assert "Recent access records" not in blocked
        _, error = viewer.post("/console/account/password", current_password=VIEWER_INITIAL,
                               password=VIEWER_CHANGED, password_confirm=VIEWER_RESET, expect=400)
        assert console.back_link(error) == "/console/account"
        assert account(db, VIEWER)[1:] == (revision, role, enabled, must_change, encoded)
        viewer.post("/console/account/password", current_password=VIEWER_INITIAL,
                    password=VIEWER_CHANGED, password_confirm=VIEWER_CHANGED)
        viewer.login(VIEWER, VIEWER_CHANGED)
        _, records = viewer.request("/console/devices")
        assert m3.DEVICE in records
        viewer.request("/console/operators", expect=403)
        viewer.post("/console/operators/create", expect=403,
                    **dict(fields, username="forbidden-user"))
        assert account(db, "forbidden-user") is None
        test_access_ticket(admin, viewer, db, trace_ids[0])

        def rotate_access(expected, enabled, role="viewer"):
            return admin.post("/console/operators/access", expect=expected,
                              operator=operator_id, revision=revision, role=role,
                              enabled=enabled)

        rotate_access(409, "false")
        assert account(db, VIEWER)[2:5] == ("viewer", 1, 0)
        revision = account(db, VIEWER)[1]
        rotate_access(303, "true", "admin")
        viewer.request("/console/", expect=303)
        viewer.login(VIEWER, VIEWER_CHANGED)
        viewer.request("/console/operators")
        revision = account(db, VIEWER)[1]
        rotate_access(303, "false")
        assert account(db, VIEWER)[3] == 0
        viewer.request("/console/", expect=303)
        viewer = Client(fixture, ip)
        viewer.login(VIEWER, VIEWER_CHANGED, expect=403)

        revision = account(db, VIEWER)[1]
        rotate_access(303, "true")
        viewer = Client(fixture, ip)
        viewer.login(VIEWER, VIEWER_CHANGED)
        revision = account(db, VIEWER)[1]
        unchanged = account(db, VIEWER)
        admin.post("/console/operators/reset", operator=operator_id, revision=revision,
                   password=VIEWER.upper(), password_confirm=VIEWER.upper(), expect=400)
        assert account(db, VIEWER) == unchanged
        with console.injected_failure(db, "INSERT ON audit_logs"):
            admin.post("/console/operators/reset", operator=operator_id, revision=revision,
                       password=VIEWER_RESET, password_confirm=VIEWER_RESET, expect=503)
            assert account(db, VIEWER) == unchanged
            viewer.request("/console/")
        admin.post("/console/operators/reset", operator=operator_id, revision=revision,
                   password=VIEWER_RESET, password_confirm=VIEWER_RESET)
        assert account(db, VIEWER)[4] == 1
        viewer.request("/console/", expect=303)
        viewer = Client(fixture, ip)
        viewer.login(VIEWER, VIEWER_CHANGED, expect=403)
        viewer.login(VIEWER, VIEWER_RESET)
        stale = Client(fixture, ip)
        _, login_page = stale.request("/console/login")
        old_csrf = console.field(login_page, "csrf")

    # Trusted host recovery stays durable across a restart. Browser sessions
    # expire along with their serving process.
    fixture.operator_command("operator-recover", VIEWER, OWNER_RECOVERED, expected=1)
    fixture.operator_command("operator-recover", OWNER, OWNER_RECOVERED)
    with fixture.service() as db:
        test_login_recovery(fixture, db, ip, stale, old_csrf)
        admin.request("/console/", expect=303)
        admin.login(OWNER, OWNER_PASSWORD, expect=403)
        admin.login(OWNER, OWNER_RECOVERED)
        _, listing = admin.request("/console/operators")
        assert OWNER in listing and VIEWER in listing
        assert account(db, VIEWER)[4] == 1
        recovered = db.execute("SELECT count(*) FROM audit_logs WHERE action='operator_recovered'")
        assert recovered.fetchone() == (1,)
        prior_cookie = admin.cookie
        admin.post("/console/logout", csrf="0" * 64, expect=403)
        admin.request("/console/")
        headers, _ = admin.post("/console/logout")
        assert headers["Location"] == "/console/login" and admin.cookie is None
        admin.cookie = prior_cookie
        admin.request("/console/", expect=303)
        test_login_throttle(fixture, ip)
    with fixture.service() as db:
        test_delegated_access(fixture, db, ip)
        test_record_pagination(fixture, db, ip, trace_ids)
    test_restored_access(fixture)
    test_console_provisioning_and_recovery(fixture, ip)
    print("Managed console access, delegation, pagination and recovery passed", fixture.ips)


def test_console_provisioning_and_recovery(fixture, ip):
    with fixture.service() as db:
        admin = Client(fixture, ip)
        admin.login(OWNER, OWNER_RECOVERED)
        viewer = Client(fixture, ip)
        viewer.login(VIEWER, VIEWER_CHANGED)

        # Viewer cannot create owners, toggle status or provision devices.
        viewer.post("/console/devices/users/create", user_id="eve", username="Eve", expect=403)
        viewer.post("/console/devices/create", device="eve-laptop", user_id="eve", vlan=10, expect=403)

        # Admin provisions owner and device via console UI.
        _, devices_page = admin.request("/console/devices")
        assert "/console/devices/create" in devices_page
        _, viewer_devices = viewer.request("/console/devices")
        assert "/console/devices/create" not in viewer_devices

        admin.post("/console/devices/users/create", user_id="eve", username="Eve")
        headers, _ = admin.post(
            "/console/devices/create",
            device="eve-laptop",
            user_id="eve",
            vlan=15,
            name="Eve laptop",
            kind="Laptop",
        )
        assert headers["Location"] == "/console/devices?device=eve-laptop"

        # Seed an expired, unrevoked certificate for eve-laptop and verify allow_expired flow.
        ca_id = hashlib.sha256(ssl.PEM_cert_to_DER_cert((fixture.root / "ca.pem").read_text())).hexdigest()
        exp_der = ssl.PEM_cert_to_DER_cert((fixture.root / "expired.pem").read_text())
        exp_pin = hashlib.sha256(exp_der).digest()
        with db:
            db.execute(
                "INSERT INTO certificates VALUES ('eve-exp',?,X'04','eve','eve-laptop',946684800,978307200)",
                (ca_id,),
            )
            db.execute("INSERT INTO certificate_fingerprints VALUES ('eve-exp',?)", (exp_pin,))

        digest = hashlib.sha256(b"console-recovery-csr").hexdigest()
        # Without allow_expired=on, invitation review rejects expired-only device.
        admin.post(
            "/console/credentials/review",
            device="eve-laptop",
            csr_sha256=digest,
            ttl_secs=600,
            expect=409,
        )
        _, review = admin.post(
            "/console/credentials/review",
            device="eve-laptop",
            csr_sha256=digest,
            ttl_secs=600,
            allow_expired="on",
            expect=200,
        )
        confirmation = console.field(review, "confirmation")
        _, issued = admin.post("/console/credentials/apply", confirmation=confirmation, expect=200)
        assert "Invitation issued" in issued
        _, creds = admin.request("/console/credentials?device=eve-laptop")
        assert "Recovery re-enrollment" in creds

        # Disabling owner blocks creating another device until re-enabled.
        admin.post("/console/devices/users/status", user_id="eve", status="disabled")
        admin.post("/console/devices/create", device="eve-phone", user_id="eve", vlan=15, expect=409)
        admin.post("/console/devices/users/status", user_id="eve", status="active")
        admin.post("/console/devices/create", device="eve-phone", user_id="eve", vlan=15)

        # Verify separate Owners menu and detail page, device reassignment, and one-click self-enrollment.
        _, owners_page = admin.request("/console/owners")
        assert "Eve" in owners_page and "/console/owners/create" in owners_page
        _, eve_detail = admin.request("/console/owners?owner=eve")
        assert "eve-laptop" in eve_detail and "eve-phone" in eve_detail

        # Create second owner Frank and test one-click web self-enrollment for eve-phone (no CSR upfront).
        admin.post("/console/owners/create", user_id="frank", username="Frank")
        _, ticket_review = admin.post(
            "/console/credentials/review",
            device="eve-phone",
            mode="ticket",
            ttl_secs=900,
            expect=200,
        )
        assert "One-time self-service link" in ticket_review
        ticket_conf = console.field(ticket_review, "confirmation")
        _, ticket_issued = admin.post("/console/credentials/apply", confirmation=ticket_conf, expect=200)
        assert "Enrollment link ready" in ticket_issued and 'class="rx-qr"' in ticket_issued
        link_match = re.search(r"/enroll#([a-f0-9]{64})", ticket_issued)
        assert link_match, "Expected one-click enrollment URL"
        self_token = link_match[1]

        # Unauthenticated device browser opens /enroll, inspects metadata, and redeems a client P-256 CSR.
        anon = Client(fixture, ip)
        _, enroll_html = anon.request("/enroll")
        assert "/console/assets/enroll.js" in enroll_html
        _, enroll_js = anon.request("/console/assets/enroll.js")
        assert "buildPkcs12" in enroll_js and "buildMobileconfig" in enroll_js
        _, info_raw = anon.request("/enroll/info", json_body={"token": self_token})
        info_json = json.loads(info_raw)
        assert info_json["device_id"] == "eve-phone"
        assert info_json["owner_username"] == "Eve"
        assert info_json["vlan"] == 15

        self_csr = enrollment.csr(fixture.root, "self-eve-phone")
        _, redeem_raw = anon.request(
            "/enroll/redeem",
            json_body={"token": self_token, "csr_der_b64": base64.b64encode(self_csr).decode()},
        )
        redeem_json = json.loads(redeem_raw)
        assert redeem_json["device_id"] == "eve-phone" and "BEGIN CERTIFICATE" in redeem_json["cert_pem"]
        cert_der = base64.b64decode(redeem_json["cert_der_b64"])
        installed_self = enrollment.install(fixture.root, "self-eve-phone", cert_der, "ca")
        m1.authenticate(fixture.root, db, ip, "TLS1.3", cert=installed_self, expected_vlan=15)

        # Spent self-enrollment link cannot be reused or looked up again.
        anon.request("/enroll/info", json_body={"token": self_token}, expect=403)
        other_csr = enrollment.csr(fixture.root, "self-eve-phone-replay")
        anon.request(
            "/enroll/redeem",
            json_body={"token": self_token, "csr_der_b64": base64.b64encode(other_csr).decode()},
            expect=403,
        )

        # Reassign eve-phone from Eve to Frank: viewer denied, admin succeeds, Eve's cert auto-revoked,
        # historical ownership retained, and Frank can self-enroll cleanly.
        viewer.post("/console/devices/reassign", device="eve-phone", user_id="frank", expect=403)
        admin.post("/console/devices/reassign", device="eve-phone", user_id="frank")
        m1.authenticate(fixture.root, db, ip, "TLS1.3", cert=installed_self, expected="reject_unregistered")
        assert db.execute(
            "SELECT reason FROM certificate_revocations WHERE cert_id=?",
            (installed_self,),
        ).fetchone() == ("reassigned",)
        assert db.execute("SELECT user_id FROM devices WHERE id='eve-phone'").fetchone() == ("frank",)
        assert db.execute("SELECT user_id FROM certificates WHERE device_id='eve-phone'").fetchone() == ("eve",)
        _, frank_detail = admin.request("/console/owners?owner=frank")
        assert "eve-phone" in frank_detail

        # Frank receives a fresh one-click self-enrollment link for eve-phone and authenticates on VLAN 15.
        _, frank_review = admin.post(
            "/console/credentials/review",
            device="eve-phone",
            mode="ticket",
            ttl_secs=900,
            expect=200,
        )
        _, frank_issued = admin.post(
            "/console/credentials/apply",
            confirmation=console.field(frank_review, "confirmation"),
            expect=200,
        )
        frank_token = re.search(r"/enroll#([a-f0-9]{64})", frank_issued)[1]
        frank_csr = enrollment.csr(fixture.root, "self-frank-phone")
        _, frank_redeem_raw = anon.request(
            "/enroll/redeem",
            json_body={"token": frank_token, "csr_der_b64": base64.b64encode(frank_csr).decode()},
        )
        frank_cert = enrollment.install(
            fixture.root,
            "self-frank-phone",
            base64.b64decode(json.loads(frank_redeem_raw)["cert_der_b64"]),
            "ca",
        )
        m1.authenticate(fixture.root, db, ip, "TLS1.3", cert=frank_cert, expected_vlan=15)

        # Frank loses his certificate file (device still with Frank):
        # viewer denied; admin atomically revokes old cert, keeps device active, and issues replacement link.
        viewer.post("/console/credentials/review", device="eve-phone", mode="replace", ttl_secs=900, expect=403)
        _, replace_review = admin.post(
            "/console/credentials/review",
            device="eve-phone",
            mode="replace",
            ttl_secs=900,
            expect=200,
        )
        assert "Review certificate replacement" in replace_review
        _, replace_issued = admin.post(
            "/console/credentials/apply",
            confirmation=console.field(replace_review, "confirmation"),
            expect=200,
        )
        assert "Enrollment link ready" in replace_issued and "Previous certificates revoked" in replace_issued
        m1.authenticate(fixture.root, db, ip, "TLS1.3", cert=frank_cert, expected="reject_revoked")
        replace_token = re.search(r"/enroll#([a-f0-9]{64})", replace_issued)[1]
        frank_csr_2 = enrollment.csr(fixture.root, "self-frank-phone-reissued")
        _, frank_redeem_2 = anon.request(
            "/enroll/redeem",
            json_body={"token": replace_token, "csr_der_b64": base64.b64encode(frank_csr_2).decode()},
        )
        frank_cert_2 = enrollment.install(
            fixture.root,
            "self-frank-phone-reissued",
            base64.b64decode(json.loads(frank_redeem_2)["cert_der_b64"]),
            "ca",
        )
        m1.authenticate(fixture.root, db, ip, "TLS1.3", cert=frank_cert_2, expected_vlan=15)
        m1.authenticate(fixture.root, db, ip, "TLS1.3", cert=frank_cert, expected="reject_revoked")

        # Verify owner profiles: guest kind, department, contact PII redaction for Viewer,
        # kind filter, optimistic profile update, and no contact leak in /enroll/info.
        guest_contact = "visitor-555-0199@example.com"
        admin.post(
            "/console/owners/create",
            user_id="guest-grace",
            username="Grace Visitor",
            kind="guest",
            department="Partner Lobby",
            contact=guest_contact,
            expires_in_secs=86400,
        )
        _, owners_guest = admin.request("/console/owners?kind=guest")
        assert "Grace Visitor" in owners_guest and "Partner Lobby" in owners_guest
        assert guest_contact in owners_guest and "Eve" not in owners_guest
        _, viewer_owners = viewer.request("/console/owners?kind=guest")
        assert "Grace Visitor" in viewer_owners and guest_contact not in viewer_owners
        viewer.post(
            "/console/owners/profile",
            user_id="guest-grace",
            expected_version=1,
            kind="employee",
            department="R&D",
            contact="",
            expires_in_secs="none",
            expect=403,
        )
        admin.post(
            "/console/owners/profile",
            user_id="guest-grace",
            expected_version=0,
            kind="employee",
            department="R&D",
            contact="",
            expires_in_secs="none",
            expect=409,
        )
        admin.post(
            "/console/owners/profile",
            user_id="guest-grace",
            expected_version=1,
            kind="contractor",
            department="Field Ops",
            contact=guest_contact,
            expires_in_secs="keep",
            expires_at=int(time.time()) + 172800,
        )
        _, grace_detail = admin.request("/console/owners?owner=guest-grace")
        assert "Contractor" in grace_detail and "Field Ops" in grace_detail

        # Provision device for time-bounded owner and verify /enroll/info omits contact PII.
        admin.post("/console/devices/create", device="grace-tablet", user_id="guest-grace", vlan=99)
        _, g_rev = admin.post("/console/credentials/review", device="grace-tablet", mode="ticket", ttl_secs=900, expect=200)
        _, g_iss = admin.post("/console/credentials/apply", confirmation=console.field(g_rev, "confirmation"), expect=200)
        g_tok = re.search(r"/enroll#([a-f0-9]{64})", g_iss)[1]
        _, g_info_raw = anon.request("/enroll/info", json_body={"token": g_tok})
        g_info = json.loads(g_info_raw)
        assert g_info["owner_kind"] == "contractor" and g_info["owner_department"] == "Field Ops"
        assert g_info["owner_expires_at"] is not None and guest_contact not in g_info_raw

        # Revoke eve-laptop and verify independent enforcement observations render in Console.
        revoke_review = admin.review("enforcement", device="eve-laptop", reason="lost")
        admin.apply("enforcement", revoke_review, expect=303)
        # Permanently revoked (disabled) device cannot use credential replacement.
        admin.post("/console/credentials/review", device="eve-laptop", mode="replace", ttl_secs=900, expect=409)
        obs_base = [
            fixture.binary, "record-observation",
            "--database", str(fixture.path),
            "--device", "eve-laptop",
            "--cert", "eve-exp",
        ]
        # Viewer token denied.
        denied = subprocess.run(
            [*obs_base, "--kind", "disconnect_reply", "--outcome", "ack", "--transport", "udp", "--source", "lab-nas-v4"],
            input=m3.VIEWER.hex().encode() + b"\n",
            capture_output=True,
            timeout=10,
        )
        assert denied.returncode == 1, denied.stderr
        for extra in (
            ["--kind", "disconnect_reply", "--outcome", "ack", "--transport", "udp", "--source", "lab-nas-v4"],
            ["--kind", "endpoint_ipv4_probe", "--outcome", "blocked", "--source", "probe-v4"],
        ):
            ok = subprocess.run(
                [*obs_base, *extra],
                input=m3.ADMIN.hex().encode() + b"\n",
                capture_output=True,
                timeout=10,
            )
            assert ok.returncode == 0, ok.stderr
        for reader in (admin, viewer):
            _, enf = reader.request("/console/enforcement?device=eve-laptop")
            assert "Ack" in enf and "lab-nas-v4" in enf
            assert "Blocked" in enf and "probe-v4" in enf
            # Unrecorded dimensions stay strictly Unknown.
            assert "Requires independent NAS observation" in enf
            assert "Requires independent IPv6 probes" in enf


def browser_fixture(fixture):
    fixture.initialize()
    with fixture.service() as db:
        fixture.observe_sessions(db)
        password = fixture.root / "browser-admin.password"
        password.touch(mode=0o600)
        password.write_text(OWNER_PASSWORD + "\n")
        print(json.dumps({
            "origin": fixture.origin, "server_ca": str(fixture.root / "ca.pem"),
            "username": OWNER, "password_file": str(password),
        }), flush=True)
        sys.stdin.readline()


def device_status_fixture(fixture, db):
    # Both grants precede the current problem. Only the expired device has
    # an accounting start. A third device has both current and old certificates.
    with db:
        db.executescript("""
            INSERT INTO devices VALUES ('retired','b','active'), ('expired','b','active');
            INSERT INTO device_policies VALUES ('retired',30,1), ('expired',40,1);
            INSERT INTO device_profiles VALUES
                ('retired','Retired workstation','Workstation',1),
                ('expired','Reception PC','Desktop',1),
                ('b','Shared desk','Desktop',1);
            INSERT INTO certificates VALUES
                ('old','fixture',x'01','b','retired',unixepoch()-7200,unixepoch()+3600),
                ('first','fixture',x'02','b','expired',unixepoch()-7200,unixepoch()-60),
                ('second','fixture',x'03','b','expired',unixepoch()-7200,unixepoch()-60),
                ('previous','fixture',x'04','b','b',unixepoch()-7200,unixepoch()-60),
                ('replacement','fixture',x'05','b','b',unixepoch()-60,unixepoch()+30*86400);
            INSERT INTO certificate_fingerprints SELECT id, randomblob(32)
                FROM certificates WHERE issuer_id='fixture';
            INSERT INTO auth_traces
                (id,created_at,nas_id,family,identifier,decision,eap,framed_count,mode,tls_version,tls_group)
            VALUES (9,unixepoch()-3600,'lab',4,1,'accept',1,0,'preferred','TLS1.3','X25519'),
                   (10,unixepoch()-3600,'lab',4,2,'accept',1,0,'preferred','TLS1.3','X25519');
            INSERT INTO grants VALUES ('past','lab','old','9',1,30,unixepoch()-3600),
                                      ('prior','lab','first','10',1,40,unixepoch()-3600);
            INSERT INTO accounting_bindings VALUES ('prior','lab','historical',10,NULL);
            INSERT INTO session_addresses VALUES
                ('prior',4,x'c0000228',32,'accounting',unixepoch()-3599,unixepoch()-3599,NULL),
                ('prior',6,x'20010db8004000000000000000000001',128,'accounting',unixepoch()-3599,unixepoch()-3599,NULL);
        """)
    m3.revoke(fixture.binary, fixture.path, device="retired", reason="retired", expected=1)


def chromium_exercise(fixture, chromium, screenshots):
    fixture.initialize()
    with fixture.service() as db:
        m3.enroll(fixture.root, db)
        device_status_fixture(fixture, db)
        with db:
            db.execute("INSERT INTO device_profiles VALUES (?, 'Lobby kiosk', 'Kiosk', 1)", (m3.DEVICE,))
            db.executescript("""
                INSERT INTO auth_traces
                    (id,created_at,nas_id,family,identifier,decision,eap,framed_count,mode,tls_version,tls_group)
                VALUES (11,unixepoch(),'lab',4,3,'accept',1,0,'preferred','TLS1.3','X25519'),
                       (12,unixepoch(),'lab',4,4,'reject_revoked',1,0,'preferred',NULL,NULL);
                INSERT INTO grants VALUES ('browser-grant','lab','a','11',1,10,unixepoch());
                INSERT INTO accounting_bindings VALUES ('browser-grant','lab','browser-session',11,NULL);
                INSERT INTO session_addresses VALUES
                    ('browser-grant',6,x'20010db80000000000000000000000a1',128,'accounting',unixepoch()+1,unixepoch()+1,NULL);
            """)
        audit_target = "browser-audit-page-fixture"
        with db:
            db.executemany("""INSERT INTO audit_logs (actor, action, target_id, reason, created_at)
                             VALUES ('fixture', 'operator_access_changed', ?, ?, ?)""",
                           [(audit_target, f"fixture event {second}", AUDIT_TIMESTAMP + second)
                            for second in range(7)])
        target = Path(__file__).with_name("operator_passkeys.mjs")
        command = ["node", str(target), chromium, str(fixture.root), fixture.origin]
        if screenshots:
            command.append(str(screenshots))
        options = {
            "credentials": {"username": OWNER, "password": OWNER_PASSWORD},
            "audit_filter": {"action": "operator_access_changed", "q": audit_target,
                             "from": AUDIT_MINUTE, "to": AUDIT_MINUTE},
        }
        subprocess.run(command, input=json.dumps(options), text=True, timeout=120, check=True)
        assert db.execute("SELECT count(*) FROM operator_passkeys").fetchone() == (0,)
        events = db.execute("""SELECT action, reason FROM audit_logs
                               WHERE action LIKE 'operator_passkey_%'
                               OR (action='operator_signed_in' AND reason='passkey')
                               ORDER BY id""").fetchall()
        assert [action for action, _ in events] == [
            "operator_passkey_added", "operator_signed_in", "operator_passkey_removed",
        ]
    print("Chromium Passkey, access diagnosis, device status and audit checks passed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    browser_modes = parser.add_mutually_exclusive_group()
    browser_modes.add_argument("--browser-fixture", action="store_true",
                               help="Keep a disposable localhost TLS fixture until stdin closes")
    browser_modes.add_argument("--passkey-browser", metavar="CHROMIUM",
                               help="Test real browser Passkey ceremonies with a virtual authenticator")
    parser.add_argument("--screenshots", type=Path,
                        help="Save desktop and mobile screenshots from --passkey-browser")
    args = parser.parse_args()
    if not __debug__ or m1.PIPE:
        raise SystemExit("Run with assertions and real local sockets")
    if args.browser_fixture:
        with tempfile.TemporaryDirectory(prefix="radix-operator-") as directory:
            browser_fixture(Fixture(args.binary.resolve(), Path(directory), m1.STACKS[-1],
                                    hostname="localhost"))
    elif args.passkey_browser:
        with tempfile.TemporaryDirectory(prefix="radix-operator-") as directory:
            chromium_exercise(BrowserFixture(args.binary.resolve(), Path(directory)),
                              args.passkey_browser, args.screenshots)
    else:
        for stack in m1.STACKS:
            with tempfile.TemporaryDirectory(prefix="radix-operator-") as directory:
                exercise(Fixture(args.binary.resolve(), Path(directory), stack))
