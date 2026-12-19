"""A07 and A08. Separate enrollment and administrator clients for the Linux lab."""
import errno
import os
from pathlib import Path
import socket
import sys
import time

import enrollment
from lab_dns import LOOPBACK
import m1
import management


ROOT = Path("/run/radix-lab")
ENROLL_SERVER = {4: "192.0.2.1", 6: "2001:db8:1::1"}
ADMIN_SERVER = {4: "198.51.100.1", 6: "2001:db8:2::1"}
ENROLL_CLIENT = {4: "192.0.2.2", 6: "2001:db8:1::2"}
ADMIN_CLIENT = {4: "198.51.100.2", 6: "2001:db8:2::2"}


def wait(name):
    deadline = time.monotonic() + 60
    while not (ROOT / name).is_file():
        if time.monotonic() > deadline:
            raise TimeoutError(f"Missing recovery marker {name}")
        time.sleep(0.02)


def signal(name):
    (ROOT / name).touch(exist_ok=False)


def no_route(family, address, port, kind=socket.SOCK_DGRAM):
    try:
        with socket.socket(LOOPBACK[family][0], kind) as probe:
            probe.settimeout(2)
            probe.connect((address, port))
    except OSError as exc:
        if exc.errno not in (errno.EAFNOSUPPORT, errno.ENETUNREACH, errno.EHOSTUNREACH,
                             errno.EADDRNOTAVAIL, errno.ENETDOWN):
            raise
    else:
        raise AssertionError(f"Unexpected IPv{family} route to {address}")


def check_link(interface, family, *, down=False):
    if (not __debug__ or sys.platform != "linux" or os.geteuid() == 0
            or m1.PIPE or not enrollment.HYBRID or ROOT.stat().st_uid != os.geteuid()
            or {name for _, name in socket.if_nameindex()} != {"lo", interface}):
        raise SystemExit("Expected an unprivileged, isolated Linux recovery client")
    if interface == "en0":
        server, client, port = ENROLL_SERVER, ENROLL_CLIENT, enrollment.PORT
        no_route(family, ADMIN_SERVER[family], management.PORT)
    else:
        server, client, port = ADMIN_SERVER, ADMIN_CLIENT, management.PORT
        no_route(family, ENROLL_SERVER[family], enrollment.PORT)

    # UDP connect only looks up a route. Check both other-family links and
    # loopback so a second address family cannot silently mask the outage.
    other = 6 if family == 4 else 4
    no_route(other, LOOPBACK[other][1], port)
    no_route(other, ENROLL_SERVER[other], enrollment.PORT)
    no_route(other, ADMIN_SERVER[other], management.PORT)
    if down:
        no_route(family, server[family], port)
        no_route(family, server[family], port, socket.SOCK_STREAM)
    else:
        with socket.socket(LOOPBACK[family][0], socket.SOCK_DGRAM) as probe:
            probe.connect((server[family], port))
            assert probe.getsockname()[0] == client[family]
        # A wildcard listener could accidentally expose the opposite API
        # on the reachable address even without any cross-link route.
        opposite = management.PORT if interface == "en0" else enrollment.PORT
        try:
            with socket.create_connection((server[family], opposite), timeout=2):
                raise AssertionError("Unexpected service on this link")
        except ConnectionRefusedError:
            pass


def enroll(binary, family):
    wait("ready")
    check_link("en0", family)
    address = ENROLL_SERVER[family]
    issuer = enrollment.Lab(binary, ROOT, [address])
    issuer.mode = "required"
    request = enrollment.csr(ROOT, "initial")
    (ROOT / "request").write_bytes(request)
    signal("requested")
    wait("invited")
    token = (ROOT / "token").read_bytes()
    der = issuer.post(address, token, request, groups=m1.BOTH)
    cert = enrollment.install(ROOT, "initial", der, "ca")
    (ROOT / "issued").write_text(cert)
    signal("enrolled")

    wait("down")
    check_link("en0", family, down=True)
    signal("outage")
    wait("retry")
    check_link("en0", family)
    issuer.post(address, token, request, groups=m1.BOTH, expected=403)
    signal("denied")


def admin(binary, family):
    wait("enrolled")
    check_link("op0", family)
    address = ADMIN_SERVER[family]
    operator = management.Management(binary, ROOT, [address])
    operator.mode = "required"
    operator.log = ROOT / "https.log"
    admin_token = (ROOT / "admin-token").read_bytes()
    viewer = (ROOT / "viewer-token").read_bytes()
    assert len(admin_token) == len(viewer) == 32 and admin_token != viewer
    operator.private.extend(token.hex().encode() for token in (admin_token, viewer))

    def post(path, body, *, token=admin_token, **options):
        return operator.post(address, path, body, token=token, groups=m1.BOTH, **options)

    device = dict(device="b")
    changed = dict(vlan=30, policy_version=2)
    restored = dict(vlan=20, policy_version=3)
    assert post(management.GET, device, token=viewer) == dict(vlan=20, policy_version=1)
    assert post(management.SET, dict(device, expected_version=1, vlan=30)) == changed
    signal("changed")

    wait("revoked")
    check_link("op0", family)
    assert post(management.GET, device, token=viewer) == changed
    rollback = dict(device, expected_version=2, restore_version=1)
    post(management.ROLLBACK, rollback, token=viewer, expected=403)
    post(management.ROLLBACK, rollback, cert=None, expected=None)
    assert post(management.GET, device) == changed
    assert post(management.ROLLBACK, rollback) == restored
    assert post(management.GET, device, token=viewer) == restored
    post(management.ROLLBACK, rollback, expected=409)
    assert post(management.GET, device) == restored
    signal("rolled-back")

    wait("retry")
    wait("denied")
    check_link("op0", family)
    assert post(management.GET, device, token=viewer) == restored
    signal("confirmed")
