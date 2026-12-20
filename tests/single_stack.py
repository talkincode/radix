"""A08. Run one transport family in an existing Linux loopback-only namespace."""
import argparse
import errno
from pathlib import Path
import socket
import ssl
import sys
import tempfile

import enforcement
import enrollment
from lab_dns import LabDNS, LOOPBACK
import m1
import m1_lab as lab
import m2
import management
import radsec
import radsec_disconnect
import udp_disconnect


def verify_isolation(family):
    if sys.platform != "linux" or {name for _, name in socket.if_nameindex()} != {"lo"}:
        raise SystemExit("A disposable Linux namespace containing only lo is required")
    selected, ip = LOOPBACK[family]
    with socket.socket(selected, socket.SOCK_DGRAM) as probe:
        probe.bind((ip, 0))
        assert probe.getsockname()[0] == ip
    other, fallback = LOOPBACK[6 if family == 4 else 4]
    # Datagram connect performs a route lookup without sending any packets.
    try:
        with socket.socket(other, socket.SOCK_DGRAM) as probe:
            probe.connect((fallback, lab.PORT))
    except OSError as exc:
        if exc.errno not in (errno.EAFNOSUPPORT, errno.ENETUNREACH, errno.EHOSTUNREACH,
                             errno.EADDRNOTAVAIL):
            raise
        print(f"IPv{family} loopback available, fallback to {fallback} blocked",
              errno.errorcode[exc.errno])
    else:
        raise SystemExit(f"Unexpected fallback route to {fallback}")


def exercise(binary, family, require_hybrid):
    ip = LOOPBACK[family][1]
    hybrid = ssl.OPENSSL_VERSION_INFO >= (3, 5)
    if m1.PIPE:
        print(f"Synthetic IPv{family} handler pipes only. No socket or isolation evidence.")
    else:
        verify_isolation(family)
    print("Python TLS library:", ssl.OPENSSL_VERSION)
    if not hybrid:
        if require_hybrid:
            raise SystemExit("Hybrid offers require Python with OpenSSL 3.5+")
        print("GAP: Hybrid offers unavailable. Required mode checks rejection only.")

    for suite, client in ((enrollment, enrollment.Lab), (management, management.Management)):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            resolve = LabDNS(family, pipe=m1.PIPE)
            probe = client(binary, root, [ip], resolve=resolve)
            for record in (None, 6 if family == 4 else 4):
                resolve.record = record
                before = resolve.queries
                try:
                    with probe.connection(ip, denied=False):
                        raise AssertionError("HTTPS connected without a matching DNS answer")
                except socket.gaierror as error:
                    assert error.errno == socket.EAI_NONAME
                assert resolve.queries == before + 1
            resolve.record = family
            before = resolve.queries
            suite.exercise(binary, root, [ip], resolve=resolve)
            assert resolve.queries > before
            transport = "synthetic DNS frames" if m1.PIPE else "loopback UDP DNS"
            print(f"IPv{family} {suite.__name__} passed with {transport} and no fallback")

    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        driver = binary.parent / "examples/packet_driver" if m1.PIPE else binary
        m1.build_peer(root)
        lab.fixtures(root)
        # The original M2 scenario provisions on the first (IPv4) run.
        # Provision locally for IPv6 so this run never needs an IPv4 listener.
        if family == 6:
            with lab.server(driver, root, [ip]) as db:
                lab.enroll(root, db)
                lab.enroll(root, db, name="b", vlan=20)
        m2.single_stack(driver, root, ip)

    with tempfile.TemporaryDirectory() as directory:
        enforcement.exercise(binary, Path(directory), [ip])

    if not m1.PIPE:
        verify_isolation(family)
        with tempfile.TemporaryDirectory() as directory:
            udp_disconnect.scenario(binary, Path(directory), ip)
        verify_isolation(family)
        with tempfile.TemporaryDirectory() as directory:
            radsec_disconnect.exercise(binary, Path(directory), ip)
        verify_isolation(family)

    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        driver = binary.parent / "examples/radsec_driver" if m1.PIPE else binary
        c_hybrid = m1.build_peer(root)
        lab.fixtures(root)
        if not c_hybrid:
            if require_hybrid:
                raise SystemExit("Hybrid EAP offers require an OpenSSL 3.5+ C peer")
            print("GAP: C peer cannot offer hybrid EAP-TLS.")
            if not (hybrid and hasattr(ssl.SSLContext, "set_groups")):
                print("GAP: Hybrid-only refusal in disabled mode was not tested.")
        for mode in ("preferred", "disabled", "required"):
            radsec.exercise(driver, root, [ip], mode, hybrid, c_hybrid)
            print(f"IPv{family} RadSec checks passed in {mode} mode")
    if not m1.PIPE:
        verify_isolation(family)
    print("External DNS, off-network bootstrap, NAS dynamic authorization and hardware traffic remain open.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--family", type=int, choices=(4, 6), required=True)
    parser.add_argument("--require-hybrid", action="store_true")
    args = parser.parse_args()
    if not __debug__:
        raise SystemExit("Assertions required")
    exercise(args.binary.resolve(), args.family, args.require_hybrid)
