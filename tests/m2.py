"""A03 and A10. Follow real EAP-TLS grants through signed accounting events."""
import argparse
from contextlib import contextmanager
import hashlib
import ipaddress
import itertools
from pathlib import Path
import socket
import struct
import tempfile

import m1
import m1_lab as lab
from m0 import attr, client

START, STOP, INTERIM = 1, 2, 3
ACCOUNTING_ON, ACCOUNTING_OFF = 7, 8
SESSION = b"synthetic-private-session"
FIRST = "2001:db8:10::1"
ROTATED = "2001:db8:10::2"
PREFIX = "2001:db8:10::/64"
V4_HOST = "192.0.2.10"
IDS = itertools.count()


def address(value):
    if "/" in value:
        prefix = ipaddress.IPv6Network(value)
        return attr(97, bytes([0, prefix.prefixlen]) + prefix.network_address.packed)
    host = ipaddress.ip_address(value)
    return attr(8 if host.version == 4 else 168, host.packed)


def request(status, *grants, addresses=(), session=SESSION):
    # Both NAS devices present the same identifiers and use the same test key.
    data = attr(32, b"lab") + attr(40, struct.pack("!I", status))
    if session is None:
        assert status in (ACCOUNTING_ON, ACCOUNTING_OFF)
    else:
        data += attr(44, session)
    data += b"".join(attr(25, grant) for grant in grants)
    data += b"".join(map(address, addresses))
    header = struct.pack("!BBH", 4, next(IDS) % 256, 20 + len(data))
    signature = hashlib.md5(header + bytes(16) + data + lab.KEY).digest()
    return header + signature + data


@contextmanager
def accounting(ip, *, source=None):
    if m1.PIPE:
        yield lambda packet: lab.pipe_request(6 if ip == lab.V6 else 4, packet, accounting=True)
        return
    with client(source or ip) as sock:
        sock.connect((ip, lab.PORT + 1))
        sock.settimeout(1)

        def send(packet):
            sock.send(packet)
            try:
                return sock.recv(4096)
            except socket.timeout:
                return None

        yield send


def acknowledge(send, packet):
    reply = send(packet)
    header = struct.pack("!BBH", 5, packet[1], 20)
    assert reply == header + hashlib.md5(header + packet[4:20] + lab.KEY).digest(), (
        "Expected a signed Accounting-Response", packet[1])


def owners(db, *expected):
    rows = db.execute("SELECT nas_id,grant_id,acct_session_id FROM online_sessions").fetchall()
    assert sorted((nas, grant.encode()) for nas, grant, _ in rows) == sorted(expected)
    assert len({token for _, _, token in rows}) == len(rows)
    assert all(len(token) == 64 and len(bytes.fromhex(token)) == 32 for _, _, token in rows)


def addresses(db, grant, *expected, expired=False):
    rows = db.execute("""SELECT family,address,prefix_len,expires_at FROM session_addresses
                         WHERE grant_id=?""", (grant.decode(),)).fetchall()
    stored = [(family, value, length) for family, value, length, _ in rows]
    networks = [ipaddress.ip_network(value) for value in expected]
    assert sorted(stored) == sorted((n.version, n.network_address.packed, n.prefixlen)
                                    for n in networks)
    assert all((end is not None) == expired for _, _, _, end in rows)


def fail_write(db, send, packet, operation):
    # Trigger the failure after the transaction has begun. Neither trace nor
    # state may survive. Some scenarios restart the daemon before retrying.
    def snapshot():
        return [db.execute(f"SELECT * FROM {table} ORDER BY rowid").fetchall()
                for table in ("auth_traces", "online_sessions", "session_addresses",
                              "accounting_bindings")]

    before = snapshot()
    with db:
        db.execute(f"""CREATE TRIGGER fail_accounting AFTER {operation}
                       BEGIN SELECT RAISE(ABORT,'synthetic failure'); END""")
    try:
        assert send(packet) is None
        assert snapshot() == before
    finally:
        with db:
            db.execute("DROP TRIGGER fail_accounting")


def fail_then_retry(db, send, packet, operation):
    fail_write(db, send, packet, operation)
    acknowledge(send, packet)


def single_stack(binary, root, ip):
    with lab.server(binary, root, [ip], fragment_size=300) as db, accounting(ip) as send:
        if ip == lab.V4:
            lab.enroll(root, db)
            lab.enroll(root, db, name="b", vlan=20)
        grant = m1.authenticate(root, db, ip, "TLS1.3")
        start = request(START, grant)
        fail_then_retry(db, send, start, "INSERT ON online_sessions")
        owners(db, ("lab", grant))
        addresses(db, grant)
        traces = m1.count(db, "auth_traces")
        acknowledge(send, start)
        assert m1.count(db, "auth_traces") == traces
        interim = request(INTERIM, grant, addresses=(FIRST, V4_HOST))
        fail_then_retry(db, send, interim, "INSERT ON session_addresses")
        addresses(db, grant, FIRST, V4_HOST)
        fail_then_retry(db, send, request(STOP, grant), "DELETE ON online_sessions")
        owners(db)
        addresses(db, grant, FIRST, V4_HOST, expired=True)
        acknowledge(send, request(START, grant))
        owners(db)
        trace = db.execute("""SELECT family,acct_status,length(session_token) FROM auth_traces
                              ORDER BY id DESC LIMIT 1""").fetchone()
        assert trace == (6 if ip == lab.V6 else 4, START, 32)

        # A reordered Stop retires this grant even if Start has not arrived.
        late = m1.authenticate(root, db, ip, "TLS1.3")
        acknowledge(send, request(INTERIM, late, addresses=(FIRST,)))
        owners(db)
        acknowledge(send, request(STOP, late))
        acknowledge(send, request(START, late))
        owners(db)
        addresses(db, late)
    print("Accounting Start, Interim and Stop rollback and retry passed", ip)


def policy_change(binary, root):
    with lab.server(binary, root, [lab.V4], fragment_size=300) as db, accounting(lab.V4) as send:
        m1.authenticate(root, db, lab.V4, "TLS1.3", change_before_ack=True,
                        expected="reject_policy_changed")
        obsolete = m1.authenticate(root, db, lab.V4, "TLS1.3", expected_vlan=20,
                                   invalidate_replay=True)
        acknowledge(send, request(START, obsolete))
        owners(db)
        m1.authenticate(root, db, lab.V4, "TLS1.3", expected_vlan=10)
    print("VLAN policy change, stale grant suppression and rollback passed")


def dual_stack(binary, root):
    config = dict(ips=[lab.V4, lab.V6], separate_nas=True, fragment_size=300)
    with lab.server(binary, root, **config) as db, accounting(lab.V4) as a, accounting(lab.V6) as b:
        first = m1.authenticate(root, db, lab.V4, "TLS1.3")
        second = m1.authenticate(root, db, lab.V6, "TLS1.3", cert="b", expected_vlan=20)
        assert first != second
        for packet in (request(START), request(START, b"unknown"),
                       request(START, first, second), request(START, second)):
            acknowledge(a, packet)
            owners(db)
        acknowledge(a, request(START, first, addresses=(FIRST, PREFIX)))
        acknowledge(b, request(START, second, addresses=(FIRST,)))
        owners(db, ("lab", first), ("other", second))
        # New identifiers bypass exact retransmission caching. Repeated reports
        # cannot duplicate an address or steal the same IP from the other NAS.
        acknowledge(a, request(START, first, addresses=(FIRST,)))
        acknowledge(a, request(INTERIM, first, addresses=(ROTATED, V4_HOST)))
        acknowledge(a, request(INTERIM, first, addresses=(ROTATED,)))
        acknowledge(a, request(INTERIM, first, session=b"another", addresses=("192.0.2.5",)))
        addresses(db, first, FIRST, PREFIX, ROTATED, V4_HOST)
        addresses(db, second, FIRST)
        owners(db, ("lab", first), ("other", second))

        delayed = m1.authenticate(root, db, lab.V4, "TLS1.3")
        newer = m1.authenticate(root, db, lab.V4, "TLS1.3")
        replacement = request(START, newer, addresses=(ROTATED,))
        fail_then_retry(db, a, replacement, "INSERT ON session_addresses")
        owners(db, ("lab", newer), ("other", second))
        addresses(db, first, FIRST, PREFIX, ROTATED, V4_HOST, expired=True)

        # The first Start for a superseded grant arrives after the new owner.
        # Roll back and retry its retirement without disturbing the new owner.
        fail_then_retry(db, a, request(START, delayed, addresses=(FIRST,)),
                        "INSERT ON accounting_bindings")
        owners(db, ("lab", newer), ("other", second))
        addresses(db, delayed)

    # The replay cache is now empty. Ownership checks must survive restart.
    with lab.server(binary, root, **config) as db, accounting(lab.V4) as a, accounting(lab.V6) as b:
        for packet in (request(START, delayed, session=b"another"),
                       request(STOP, first), request(START, first),
                       request(INTERIM, first, addresses=(FIRST,)), request(STOP, second),
                       request(STOP, newer, second), request(STOP)):
            acknowledge(a, packet)
            owners(db, ("lab", newer), ("other", second))
        addresses(db, newer, ROTATED)
        addresses(db, second, FIRST)
        acknowledge(a, request(STOP, newer))
        owners(db, ("other", second))
        acknowledge(b, request(STOP, second))
        owners(db)
        for grant in (first, newer):
            acknowledge(a, request(START, grant))
        owners(db)
        assert SESSION not in (root / "service.log").read_bytes()
        assert all(SESSION not in f.read_bytes() for f in root.glob("test.db*"))
    print("A03/A10 grant ownership, rotation, address reuse and late accounting passed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    args = parser.parse_args()
    if not __debug__:
        raise SystemExit("Assertions required")
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        binary = args.binary.resolve()
        print("Test transport:", "handler pipes (no UDP evidence)" if m1.PIPE else "UDP loopback")
        m1.build_peer(root)
        lab.fixtures(root)
        for ip in (lab.V4, lab.V6):
            single_stack(binary, root, ip)
        policy_change(binary, root)
        dual_stack(binary, root)
