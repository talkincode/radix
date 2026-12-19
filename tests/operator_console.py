"""Managed browser identity lifecycle on the dedicated TLS console listener."""

import argparse
from contextlib import ExitStack, closing
import http.client
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlencode
from urllib.request import urlopen

import console
import m1
import m3
import management


PORT = 20443
OWNER = "managed-admin"
VIEWER = "managed-viewer-lab"
OWNER_PASSWORD = "fixture-admin ladder river sunrise 42"
OWNER_RECOVERED = "fixture-recovery temple linen valley 26"
VIEWER_INITIAL = "fixture-first cobalt lighthouse ribbon 13"
VIEWER_CHANGED = "fixture-second spruce parrot island 57"
VIEWER_RESET = "fixture-reset window comet zephyr 38"
SECRET_WORDS = (OWNER_PASSWORD, OWNER_RECOVERED, VIEWER_INITIAL, VIEWER_CHANGED, VIEWER_RESET)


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


def exercise(fixture):
    fixture.initialize()
    fixture.operator_command("operator-bootstrap", OWNER, VIEWER_INITIAL, expected=1)
    with fixture.service() as db:
        fixture.observe_sessions(db)
        for ip in fixture.ips:
            operator = Client(fixture, ip)
            test_isolation(fixture, operator, ip)
            operator.login(OWNER, OWNER_PASSWORD)
            _, listing = operator.request("/console/operators")
            assert OWNER in listing and "viewer" in listing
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
        assert "Admission decisions" not in blocked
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

    # Trusted host recovery stays durable across a restart. Browser sessions
    # expire along with their serving process.
    fixture.operator_command("operator-recover", VIEWER, OWNER_RECOVERED, expected=1)
    fixture.operator_command("operator-recover", OWNER, OWNER_RECOVERED)
    with fixture.service() as db:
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
    print("Managed console access and operator recovery passed", fixture.ips)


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


def chromium_exercise(fixture, chromium, screenshots):
    fixture.initialize()
    with fixture.service() as db:
        m3.enroll(fixture.root, db)
        target = Path(__file__).with_name("operator_passkeys.mjs")
        command = ["node", str(target), chromium, str(fixture.root), fixture.origin]
        if screenshots:
            command.append(str(screenshots))
        subprocess.run(command, input=json.dumps({"username": OWNER, "password": OWNER_PASSWORD}),
                       text=True, timeout=90, check=True)
        assert db.execute("SELECT count(*) FROM operator_passkeys").fetchone() == (0,)
        events = db.execute("""SELECT action, reason FROM audit_logs
                               WHERE action LIKE 'operator_passkey_%'
                               OR (action='operator_signed_in' AND reason='passkey')
                               ORDER BY id""").fetchall()
        assert [action for action, _ in events] == [
            "operator_passkey_added", "operator_signed_in", "operator_passkey_removed",
        ]
    print("Chromium Passkey enrollment, sign-in and removal passed")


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
