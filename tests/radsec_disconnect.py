"""A03, A04, A06, A08 and A10. Exercise RadSec Disconnect on a loopback NAS."""
import argparse
from contextlib import closing, contextmanager
import hashlib
import json
import os
from pathlib import Path
import select
import shutil
import signal
import socket
import sqlite3
import ssl
import stat
import subprocess
import tempfile
from unittest.mock import patch

import diagnostics
import enforcement
import lab_disconnect
import m1
import m1_lab as lab
import m2
import m3
import management
import operations
import radsec
import recovery
import udp_disconnect as udp
from m0 import ZERO, attr
from udp_disconnect import NAS, NAS_IDENTIFIER, PORT, SELECTORS


WIRE_KEY = b"radsec"
RADSEC_PORT = 18644
PRIMARY = m2.SESSION + b"-a"
SIBLING = m2.SESSION + b"-b"
LOST = m2.SESSION + b"-lost\x00\xff"
HELD = m2.SESSION + b"-held\x00\xfe"
UNBOUND = m2.SESSION + b"-unbound"


@contextmanager
def operator(binary, config, session, grant, *, token=m3.ADMIN,
             device=m3.DEVICE, selectors=SELECTORS):
    env = dict(os.environ, RADIX_TEST_SECRET=radsec.NAS_SECRET.decode("ascii"))
    args = [binary, "disconnect-session", "--config", config, "--transport", "radsec"]
    with subprocess.Popen(args, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE) as proc:
        try:
            intent = dict(token=token.hex(), device=device, nas=NAS, session=session.hex(),
                          grant=grant.decode("ascii"), port=PORT)
            if selectors is not None:
                intent["selectors"] = selectors
            enforcement.send(proc, intent)
            yield proc
            assert proc.poll() is not None, "Missing RadSec Disconnect result"
            assert not proc.stdout.read() and not proc.stderr.read()
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()


def expect_result(proc, outcome):
    # The local CLI deadline is longer than the reverse RadSec deadline.
    if not select.select([proc.stdout], [], [], 14)[0]:
        raise TimeoutError("Missing RadSec Disconnect result")
    assert json.loads(proc.stdout.readline(2048)) == dict(
        event="result", outcome=outcome, enforcement="unknown"), outcome
    assert proc.wait(timeout=5) == 0


class Inventory:
    """Use the NAS session table rather than the IP or the server's database."""

    def __init__(self):
        self.grants = {}
        self.nonces = set()

    def observe(self, proc, session):
        event = enforcement.receive(proc)
        nonce = event.get("id")
        assert event == dict(event="observe", id=nonce), event
        assert len(bytes.fromhex(nonce)) == 16 and nonce not in self.nonces
        self.nonces.add(nonce)
        return dict(id=nonce, nas=NAS, nas_identifier=NAS_IDENTIFIER,
                    session=session.hex(), grant=self.grants[session].decode("ascii"),
                    port=PORT, selectors=SELECTORS)


def received_request(nas, inventory, session, observation):
    nonce = bytes.fromhex(observation["id"])
    attrs = (attr(32, NAS_IDENTIFIER.encode("ascii")) + attr(44, session)
             + attr(5, SELECTORS["nas_port"].to_bytes(4, "big"))
             + attr(87, PORT.encode("ascii"))
             + attr(31, SELECTORS["calling_station_id"].encode("ascii"))
             + attr(1, SELECTORS["user_name"].encode("ascii")))
    proxy = attr(33, nonce)
    wire = nas.reply()
    assert wire == lab_disconnect._frame(40, nonce[0], attrs + proxy, ZERO, WIRE_KEY)
    assert inventory.grants[session] == observation["grant"].encode("ascii")
    return wire, proxy


def response_frame(request, code):
    wire, proxy = request
    return lab_disconnect._frame(code, wire[1], proxy, wire[4:20], WIRE_KEY)


def answer(nas, request, code):
    result = response_frame(request, code)
    # Split the ACK header from the rest, independent of TCP segmentation.
    write(nas, result[:2])
    write(nas, result[2:])


def write(nas, packet):
    assert nas.run(nas.tls.write, packet) == len(packet)


def check_no_request(*sockets):
    assert not select.select(sockets, [], [], 0.05)[0], "Unsolicited RadSec output"


def account(nas, status, session, grant, addresses=()):
    m2.acknowledge(nas.send, m2.request(status, grant, session=session, addresses=addresses))


def peer(sock, root):
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    # OpenSSL 3.0 builds of Python may expose only set_ecdh_curve, which
    # rejects X25519 although it appears in the provider's default offer.
    groups = m1.CLASSICAL if hasattr(ssl.SSLContext, "set_groups") else m1.BOTH
    nas = radsec.Nas(root, (sock.sendall, lambda: sock.recv(65536)),
                     cert="mismatch", groups=groups)
    nas.run(nas.tls.do_handshake)
    assert nas.tls.version() == "TLSv1.3"
    return nas


def check_lost_stream(binary, config, inventory, prior):
    held = inventory.grants[HELD]
    with operator(binary, config, HELD, held, token=m3.VIEWER) as proc:
        expect_result(proc, "denied")
    with operator(binary, config, HELD, held) as proc:
        inventory.observe(proc, HELD)
        enforcement.send(proc, prior)
        expect_result(proc, "unknown")
    with operator(binary, config, HELD, held) as proc:
        enforcement.send(proc, inventory.observe(proc, HELD))
        expect_result(proc, "unavailable")


def after_restart(binary, root, ip, configured, inventory, before, prior):
    """A durable accounting binding cannot restore a terminated TLS stream."""
    config = root / "radix.toml"
    old, b, lost = (inventory.grants[key] for key in (HELD, SIBLING, LOST))
    with patch.object(radsec, "write_config", configured), \
            patch.object(radsec, "PORT", RADSEC_PORT), \
            radsec.service(binary, root, [ip], "preferred"), \
            closing(sqlite3.connect(root / "test.db")) as db, \
            socket.create_connection((ip, radsec.PORT), timeout=5) as wire, \
            socket.create_connection((ip, radsec.PORT), timeout=5) as other_wire, \
            patch.object(lab, "KEY", WIRE_KEY):
        assert m3.snapshot(db) == before
        nas, other = peer(wire, root), peer(other_wire, root)
        # A genuine Interim on a new stream cannot substitute for the Start.
        account(nas, m2.INTERIM, HELD, old)
        check_lost_stream(binary, config, inventory, prior)
        check_no_request(wire, other_wire)
        assert m3.snapshot(db) == before

        # B keeps its original session and receives A's old ID on the second
        # stream. Both grants report the same addresses as the old session.
        fresh = m1.authenticate(root, db, ip, "TLS1.3", cert="b", expected_vlan=20,
                                send_fn=other.send)
        inventory.grants[HELD] = fresh
        account(other, m2.START, HELD, fresh, enforcement.SHARED)
        for status in (m2.STOP, m2.START, m2.INTERIM):
            addresses = (m2.ROTATED,) if status == m2.INTERIM else ()
            account(nas, status, HELD, old, addresses)
            m2.owners(db, (NAS, b), (NAS, fresh), (NAS, lost))
        with operator(binary, config, HELD, old) as proc:
            expect_result(proc, "ineligible")
        check_no_request(wire, other_wire)
        assert inventory.grants[SIBLING] == b and inventory.grants[HELD] == fresh
        m2.addresses(db, old, *enforcement.SHARED, expired=True)
        for grant in (b, fresh):
            m2.addresses(db, grant, *enforcement.SHARED)
        account(nas, m2.INTERIM, SIBLING, b)
        account(other, m2.INTERIM, HELD, fresh)
        for cert in ("a", "renewed"):
            m1.authenticate(root, db, ip, "TLS1.3", cert=cert, expected="reject_revoked",
                            send_fn=nas.send)
        m1.authenticate(root, db, ip, "TLS1.3", cert="b", expected_vlan=20, send_fn=other.send)
        assert m3.snapshot(db)[:4] == before[:4]
        m2.owners(db, (NAS, b), (NAS, fresh), (NAS, lost))
    print(f"{ip}: RadSec restart refused stream inheritance and preserved both B bindings")


def recover_socket(binary, root, previous):
    """Only after reaping our own child, remove its exact stale socket."""
    control = root / "control.sock"
    env = dict(os.environ, RADIX_TEST_SECRET=radsec.NAS_SECRET.decode("ascii"))
    failed = subprocess.run([binary, "--config", root / "radix.toml"], env=env,
                            capture_output=True, timeout=5)
    assert failed.returncode != 0 and b'"ready"' not in failed.stderr
    assert b"RadSec Disconnect socket unavailable" in failed.stderr
    current = control.lstat()
    assert stat.S_ISSOCK(current.st_mode) and os.path.samestat(previous, current)
    control.unlink()


def event(db, ip, grant, vlan):
    row = diagnostics.event(db, grant, NAS, 6 if ip == lab.V6 else 4, vlan, "TLS1.3")
    group, = db.execute("SELECT transport_tls_group FROM auth_traces WHERE id=?",
                        (row["trace_id"],)).fetchone()
    assert group in ("X25519", "secp256r1", "secp384r1", m1.HYBRID)
    row.update(transport="radsec", transport_tls_version="TLS1.3", transport_tls_group=group)
    return row


def history(binary, db, *rows):
    for token in (m3.VIEWER, m3.ADMIN):
        for address in enforcement.SHARED:
            assert diagnostics.audit(binary, db, address, token=token) == list(rows)


def expect_closed(nas):
    # A timeout waiting for EOF must fail, as must any further application data.
    try:
        nas.exact(1)
    except (EOFError, ConnectionResetError):
        return
    raise AssertionError("Unexpected data after failed reverse Disconnect")


def recheck_after_timeout(binary, root, ip, inventory, prior, retired, expected, rows):
    """Reopen the same database without inheriting a failed control stream."""
    config = root / "radix.toml"
    held, fresh, sibling = (inventory.grants[key] for key in (HELD, PRIMARY, SIBLING))
    with radsec.service(binary, root, [ip], "preferred"), \
            closing(sqlite3.connect(root / "test.db")) as db, \
            socket.create_connection((ip, radsec.PORT), timeout=5) as wire, \
            patch.object(lab, "KEY", WIRE_KEY):
        assert m3.snapshot(db) == expected
        nas = peer(wire, root)
        account(nas, m2.INTERIM, HELD, held)
        with operator(binary, config, PRIMARY, retired) as proc:
            expect_result(proc, "ineligible")
        check_lost_stream(binary, config, inventory, prior)
        check_no_request(wire)
        assert m3.snapshot(db) == expected
        account(nas, m2.STOP, PRIMARY, retired)
        for session, grant in ((PRIMARY, fresh), (SIBLING, sibling)):
            account(nas, m2.INTERIM, session, grant)
            m2.addresses(db, grant, *enforcement.SHARED)
        m2.owners(db, (NAS, fresh), (NAS, sibling), (NAS, held))
        history(binary, db, *rows)
        assert m3.snapshot(db)[:4] == expected[:4]


def restore_after_timeout(binary, root, ip, inventory, prior, accepted, rows):
    """The NAS reuses the second slot while Radix is offline."""
    restored = root / "restored"
    restored.mkdir(mode=0o700)
    target = restored / "test.db"
    source = (root / "test.db").as_uri() + "?mode=ro"
    with closing(sqlite3.connect(source, uri=True)) as db:
        expected = recovery.checkpoint(db)
        committed = m3.snapshot(db)[:4]
        recovery.backup(db, root / "current.db")
    saved = inventory.grants.copy()
    held = saved[HELD]
    inventory.grants[HELD] = accepted
    assert len(set(inventory.grants.values())) == 3
    assert not recovery.restore(root / "before-reuse.db", target, expected)
    assert not list(restored.iterdir())
    assert recovery.restore(root / "current.db", target, expected)
    for name in ("ca.pem", "server.pem", "server.key", "a.pem", "untrusted.pem", "mismatch.pem"):
        shutil.copy(root / name, restored)

    def owners(db, grants):
        enforcement.owners(db, {(NAS, key): grant for key, grant in grants.items()},
                           nas_key=radsec.NAS_SECRET)

    def compare(db, reader):
        version = db.execute("PRAGMA data_version").fetchone()
        history(binary, db, *rows)
        redacted = [{k: v for k, v in row.items() if k != "nas_id"} for row in rows]
        for address in enforcement.SHARED:
            assert reader.search(address) == redacted
        assert db.execute("PRAGMA data_version").fetchone() == version
        return redacted

    config = restored / "radix.toml"
    test = management.Management(binary, restored, [ip])
    private = [*saved.values(), accepted]
    test.private.extend(private)
    with radsec.service(binary, restored, [ip], "preferred"), \
            closing(sqlite3.connect(target)) as db, \
            socket.create_connection((ip, radsec.PORT), timeout=5) as wire, \
            operations.session(test) as reader, patch.object(lab, "KEY", WIRE_KEY):
        assert recovery.checkpoint(db) == expected
        nas = peer(wire, root)
        owners(db, saved)
        with operations.session(test, m3.ADMIN) as denied:
            denied.search(m2.FIRST, denied=True)
        compare(db, reader)
        # Accounting still shows A. A fresh observation already identifies B.
        with operator(binary, config, HELD, held, token=m3.VIEWER) as proc:
            expect_result(proc, "denied")
        with operator(binary, config, HELD, held) as proc:
            inventory.observe(proc, HELD)
            enforcement.send(proc, prior)
            expect_result(proc, "unknown")
        with operator(binary, config, HELD, held) as proc:
            enforcement.send(proc, inventory.observe(proc, HELD))
            expect_result(proc, "ineligible")
        check_no_request(wire)
        assert recovery.checkpoint(db) == expected

        def start():
            account(nas, m2.START, HELD, accepted, enforcement.SHARED)

        result = reader.search(m2.FIRST, before_lf=start)
        pending = dict(event(db, ip, held, 10), revoked=True)
        rows[rows.index(pending)] = dict(pending, closed=True)
        rows.insert(0, event(db, ip, accepted, 20))
        owners(db, inventory.grants)
        assert result == compare(db, reader)
        for status in (m2.STOP, m2.START, m2.INTERIM):
            account(nas, status, HELD, held, (m2.ROTATED,))
            owners(db, inventory.grants)
        with operator(binary, config, HELD, held) as proc:
            expect_result(proc, "ineligible")
        check_no_request(wire)
        assert diagnostics.audit(binary, db, m2.ROTATED) == []
        m2.addresses(db, held, *enforcement.SHARED, expired=True)
        for session, grant in inventory.grants.items():
            account(nas, m2.INTERIM, session, grant)
            m2.addresses(db, grant, *enforcement.SHARED)
        for cert in ("a", "renewed"):
            m1.authenticate(root, db, ip, "TLS1.3", cert=cert, expected="reject_revoked",
                            send_fn=nas.send)
        private.append(m1.authenticate(root, db, ip, "TLS1.3", cert="b", expected_vlan=20,
                                       send_fn=nas.send))
        owners(db, inventory.grants)
        compare(db, reader)
        assert m3.snapshot(db)[:4] == committed
    enforcement.check_log(restored, private)
    with closing(sqlite3.connect(source, uri=True)) as db:
        assert recovery.checkpoint(db) == expected
    print(f"{ip}: RadSec restore protected all three B bindings across delayed Start and late A events")


def inflight_reuse(binary, root, ip, code):
    """B takes A's session ID before the first reverse request times out."""
    assert ip in (lab.V4, lab.V6) and not m1.PIPE
    m1.build_peer(root)
    lab.fixtures(root)
    inventory = Inventory()
    config = root / "radix.toml"
    path = root / "test.db"
    with radsec.service(binary, root, [ip], "preferred"), \
            closing(sqlite3.connect(path)) as db, \
            socket.create_connection((ip, radsec.PORT), timeout=5) as first, \
            socket.create_connection((ip, radsec.PORT), timeout=5) as second, \
            socket.create_connection((ip, radsec.PORT), timeout=5) as third, \
            patch.object(lab, "KEY", WIRE_KEY):
        m3.enroll(root, db)
        original, survivor, alternate = (peer(sock, root) for sock in (first, second, third))
        a = m1.authenticate(root, db, ip, "TLS1.3", send_fn=original.send)
        held = m1.authenticate(root, db, ip, "TLS1.3", cert="renewed", send_fn=alternate.send)
        b = m1.authenticate(root, db, ip, "TLS1.3", cert="b", expected_vlan=20,
                            send_fn=survivor.send)
        fresh = m1.authenticate(root, db, ip, "TLS1.3", cert="b", expected_vlan=20,
                                send_fn=survivor.send)
        inventory.grants = {PRIMARY: a, HELD: held, SIBLING: b}
        for stream, session in ((original, PRIMARY), (alternate, HELD), (survivor, SIBLING)):
            account(stream, m2.START, session, inventory.grants[session], enforcement.SHARED)
        m3.revoke(binary, path, expected=2)
        committed = m3.snapshot(db)
        old = dict(event(db, ip, a, 10), revoked=True)
        pending = dict(event(db, ip, held, 10), revoked=True)
        sibling, replacement = event(db, ip, b, 20), event(db, ip, fresh, 20)
        history(binary, db, sibling, pending, old)
        recovery.backup(db, root / "before-reuse.db")

        with operator(binary, config, PRIMARY, a) as proc:
            observed = inventory.observe(proc, PRIMARY)
            enforcement.send(proc, observed)
            request = received_request(original, inventory, PRIMARY, observed)
            delayed = response_frame(request, code)
            # A NAK leaves A in the table until the independent session change.
            if code == lab_disconnect.ACK:
                assert inventory.grants.pop(PRIMARY) == a
            else:
                assert code == lab_disconnect.NAK and inventory.grants[PRIMARY] == a
            inventory.grants[PRIMARY] = fresh
            account(survivor, m2.START, PRIMARY, fresh, enforcement.SHARED)
            # A signed response on the original stream proves it was still
            # serving frames after the replacement Start, before the timeout.
            account(original, m2.INTERIM, PRIMARY, a, (m2.ROTATED,))
            assert proc.poll() is None
            m2.owners(db, (NAS, fresh), (NAS, b), (NAS, held))
            expect_result(proc, "unknown")
        expect_closed(original)
        old["closed"] = True
        m2.addresses(db, a, *enforcement.SHARED, expired=True)
        assert diagnostics.audit(binary, db, m2.ROTATED) == []
        history(binary, db, replacement, sibling, pending, old)
        after_start = m3.snapshot(db)
        assert after_start[:4] == committed[:4]
        with operator(binary, config, PRIMARY, a) as proc:
            expect_result(proc, "ineligible")
        with operator(binary, config, HELD, held, token=m3.VIEWER) as proc:
            expect_result(proc, "denied")
        check_no_request(second, third)

        # Deliberately misdeliver the intact old reply to another pending request
        # on the same pinned NAS. Only that control stream should be lost.
        with operator(binary, config, HELD, held) as proc:
            prior = inventory.observe(proc, HELD)
            enforcement.send(proc, prior)
            current = received_request(alternate, inventory, HELD, prior)
            assert current[1] != request[1]
            write(alternate, delayed)
            expect_result(proc, "unknown")
        expect_closed(alternate)
        with operator(binary, config, HELD, held) as proc:
            enforcement.send(proc, inventory.observe(proc, HELD))
            expect_result(proc, "unavailable")
        check_no_request(second)
        assert m3.snapshot(db) == after_start

        for status in (m2.STOP, m2.START, m2.INTERIM):
            account(survivor, status, PRIMARY, a, (m2.ROTATED,) if status == m2.INTERIM else ())
            m2.owners(db, (NAS, fresh), (NAS, b), (NAS, held))
        for session, grant in ((SIBLING, b), (PRIMARY, fresh)):
            account(survivor, m2.INTERIM, session, grant)
            m2.addresses(db, grant, *enforcement.SHARED)
        assert diagnostics.audit(binary, db, m2.ROTATED) == []
        history(binary, db, replacement, sibling, pending, old)
        for cert in ("a", "renewed"):
            m1.authenticate(root, db, ip, "TLS1.3", cert=cert, expected="reject_revoked",
                            send_fn=survivor.send)
        accepted = m1.authenticate(root, db, ip, "TLS1.3", cert="b", expected_vlan=20,
                                   send_fn=survivor.send)
        assert inventory.grants == {PRIMARY: fresh, SIBLING: b, HELD: held}
        assert m3.snapshot(db)[:4] == committed[:4]
        m2.owners(db, (NAS, fresh), (NAS, b), (NAS, held))
        expected = m3.snapshot(db)
    enforcement.check_log(root, [a, held, b, fresh, accepted])
    # Both commands return unknown. Distinguish timeout from rejection of
    # the delayed reply without using timing thresholds on a shared runner.
    logs = map(json.loads, (root / "service.log").read_text().splitlines())
    reasons = [entry["reason"] for entry in logs if entry["event"] == "radsec_closed"]
    assert reasons.count("radsec_disconnect_timeout") == 1
    assert reasons.count("radsec_disconnect_invalid_reply") == 1
    recheck_after_timeout(binary, root, ip, inventory, prior, a, expected,
                          (replacement, sibling, pending, old))
    enforcement.check_log(root, [a, held, b, fresh, accepted])
    restore_after_timeout(binary, root, ip, inventory, prior, accepted,
                          [replacement, sibling, pending, old])
    label = "ACK" if code == lab_disconnect.ACK else "NAK"
    print(f"{ip}: RadSec timeout and late {label} preserved both B sessions on the surviving stream"
          " and after restart")


def crash_recovery(binary, root, ip):
    """Interrupt an actual reverse request before the NAS returns its ACK."""
    assert ip in (lab.V4, lab.V6) and not m1.PIPE
    m1.build_peer(root)
    lab.fixtures(root)
    inventory = Inventory()
    config = root / "radix.toml"
    path = root / "test.db"
    control = root / "control.sock"

    with radsec.service(binary, root, [ip], "preferred", expect_kill=True) as daemon, \
            socket.create_connection((ip, radsec.PORT), timeout=5) as wire, \
            patch.object(lab, "KEY", WIRE_KEY):
        previous = control.lstat()
        nas = peer(wire, root)
        with closing(sqlite3.connect(path)) as db:
            m3.enroll(root, db)
            a = m1.authenticate(root, db, ip, "TLS1.3", send_fn=nas.send)
            b = m1.authenticate(root, db, ip, "TLS1.3", cert="b", expected_vlan=20,
                                send_fn=nas.send)
            inventory.grants = {HELD: a, SIBLING: b}
            for session, grant in inventory.grants.items():
                account(nas, m2.START, session, grant, enforcement.SHARED)
            # B has a second valid grant. Its Start will be delayed until recovery.
            fresh = m1.authenticate(root, db, ip, "TLS1.3", cert="b", expected_vlan=20,
                                    send_fn=nas.send)
            m3.revoke(binary, path, expected=2)
            old = event(db, ip, a, 10)
            survivor = event(db, ip, b, 20)
            new = event(db, ip, fresh, 20)
            old["revoked"] = True
            history(binary, db, survivor, old)
            pending = m3.snapshot(db)

        with operator(binary, config, HELD, a) as proc:
            prior = inventory.observe(proc, HELD)
            enforcement.send(proc, prior)
            received_request(nas, inventory, HELD, prior)
            assert inventory.grants.pop(HELD) == a
            # No reply or Stop. The controller survives the loss of its daemon.
            daemon.kill()
            assert daemon.wait(timeout=5) == -signal.SIGKILL
            expect_result(proc, "unknown")
    enforcement.check_log(root, [a, b, fresh])
    assert inventory.grants == {SIBLING: b}
    inventory.grants[HELD] = fresh
    with operator(binary, config, HELD, a) as proc:
        expect_result(proc, "unavailable")
    recover_socket(binary, root, previous)

    with radsec.service(binary, root, [ip], "preferred"), \
            closing(sqlite3.connect(path)) as db, \
            socket.create_connection((ip, radsec.PORT), timeout=5) as wire, \
            patch.object(lab, "KEY", WIRE_KEY):
        assert m3.snapshot(db) == pending
        nas = peer(wire, root)
        account(nas, m2.INTERIM, SIBLING, b)
        m2.owners(db, (NAS, a), (NAS, b))
        history(binary, db, survivor, old)
        with operator(binary, config, HELD, a, token=m3.VIEWER) as proc:
            expect_result(proc, "denied")
        with operator(binary, config, HELD, a) as proc:
            inventory.observe(proc, HELD)
            enforcement.send(proc, prior)
            expect_result(proc, "unknown")
        with operator(binary, config, HELD, a) as proc:
            enforcement.send(proc, inventory.observe(proc, HELD))
            expect_result(proc, "ineligible")
        check_no_request(wire)
        assert m3.snapshot(db) == pending
        account(nas, m2.START, HELD, fresh, enforcement.SHARED)
        old["closed"] = True
        history(binary, db, new, survivor, old)
        for status in (m2.STOP, m2.START, m2.INTERIM):
            account(nas, status, HELD, a, (m2.ROTATED,) if status == m2.INTERIM else ())
            m2.owners(db, (NAS, b), (NAS, fresh))
        with operator(binary, config, HELD, a) as proc:
            expect_result(proc, "ineligible")
        check_no_request(wire)
        history(binary, db, new, survivor, old)
        assert diagnostics.audit(binary, db, m2.ROTATED) == []
        m2.addresses(db, a, *enforcement.SHARED, expired=True)
        for grant in (b, fresh):
            m2.addresses(db, grant, *enforcement.SHARED)
        for cert in ("a", "renewed"):
            m1.authenticate(root, db, ip, "TLS1.3", cert=cert, expected="reject_revoked",
                            send_fn=nas.send)
        accepted = m1.authenticate(root, db, ip, "TLS1.3", cert="b", expected_vlan=20,
                                   send_fn=nas.send)
        assert m3.snapshot(db)[:4] == pending[:4]
        assert inventory.grants == {HELD: fresh, SIBLING: b}
        m2.owners(db, (NAS, b), (NAS, fresh))
    assert not control.exists()
    enforcement.check_log(root, [a, b, fresh, accepted])
    print(f"{ip}: RadSec daemon crash left the result unknown. Fresh inventory protected B.")


def report_without_class(db, nas, ip, status, session=None):
    """Record signed accounting without identifying a grant."""
    previous, = db.execute("SELECT max(id) FROM auth_traces").fetchone()
    if status in (m2.START, m2.ACCOUNTING_ON):
        transport = "udp"
        with m2.accounting(ip) as send:
            m2.acknowledge(send, m2.request(status, session=session))
    else:
        transport = "radsec"
        with patch.object(lab, "KEY", WIRE_KEY):
            m2.acknowledge(nas.send, m2.request(status, session=session))
    [(trace, source, family, kind, recorded, token)] = db.execute("""
        SELECT id,nas_id,family,transport,acct_status,session_token FROM auth_traces
        WHERE id>? AND decision='accounting_recorded'""", (previous,)).fetchall()
    assert (source, family, kind, recorded) == (NAS, 6 if ip == lab.V6 else 4, transport, status)
    if session is None:
        assert token is None
    else:
        assert token == enforcement.session_token(NAS, session, lab.KEY)
    return trace, transport


def restore_session_report(root, trace, sibling_trace):
    """A correct outbox and trace sequence cannot establish which session was reported."""
    restored = root / "restored"
    restored.mkdir(mode=0o700)
    target = restored / "test.db"
    current, changed = root / "current.db", root / "misattributed.db"
    with closing(sqlite3.connect((root / "test.db").as_uri() + "?mode=ro", uri=True)) as db:
        expected = recovery.checkpoint(db)
        recovery.backup(db, current)
        recovery.backup(db, changed)
        with closing(sqlite3.connect(changed)) as wrong:
            with wrong:
                assert wrong.execute("""UPDATE auth_traces SET session_token=(
                    SELECT session_token FROM auth_traces WHERE id=?) WHERE id=?""",
                    (sibling_trace, trace)).rowcount == 1
            assert wrong.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
            assert not wrong.execute("PRAGMA foreign_key_check").fetchall()
            assert recovery.bindings(wrong) == recovery.bindings(db)
            assert recovery.trace_sequence(wrong) == recovery.trace_sequence(db)
    for candidate in (root / "before-report.db", changed):
        assert not recovery.restore(candidate, target, expected)
        assert not list(restored.iterdir())
    assert recovery.restore(current, target, expected)
    for name in ("ca.pem", "server.pem", "server.key", "a.pem", "untrusted.pem", "mismatch.pem"):
        shutil.copy(root / name, restored)
    return restored, expected


def nas_accounting_change(binary, root, ip, status):
    """Distinguish competing reports on one session from NAS-wide events."""
    assert ip in (lab.V4, lab.V6) and not m1.PIPE
    labels = {m2.ACCOUNTING_ON: "Accounting-On", m2.ACCOUNTING_OFF: "Accounting-Off",
              m2.START: "Start without Class", m2.STOP: "Stop without Class"}
    scoped = status in (m2.START, m2.STOP)
    assert status in labels
    m1.build_peer(root)
    lab.fixtures(root)
    path = root / "test.db"
    family = 6 if ip == lab.V6 else 4
    inventory = Inventory()
    with socket.socket(socket.AF_INET6 if family == 6 else socket.AF_INET,
                       socket.SOCK_DGRAM) as sock:
        sock.bind((ip, 0))
        sock.settimeout(4)
        with radsec.service(binary, root, [ip], "preferred", mixed=True), \
                closing(sqlite3.connect(path)) as db, \
                socket.create_connection((ip, radsec.PORT), timeout=5) as wire:
            config = udp.control_config(root, sock)
            m3.enroll(root, db)
            nas = peer(wire, root)
            with patch.object(lab, "KEY", WIRE_KEY):
                a = m1.authenticate(root, db, ip, "TLS1.3", send_fn=nas.send)
                b = m1.authenticate(root, db, ip, "TLS1.3", cert="b", expected_vlan=20,
                                    send_fn=nas.send)
                inventory.grants = {HELD: a, SIBLING: b}
                for session, grant in inventory.grants.items():
                    account(nas, m2.START, session, grant, enforcement.SHARED)
            datagrams = udp.Peer(sock, ip, inventory.grants)
            m3.revoke(binary, path, expected=2)
            committed = m3.snapshot(db)
            old = dict(event(db, ip, a, 10), revoked=True)
            sibling = event(db, ip, b, 20)

            if scoped:
                # The same status on B's session must not suppress either command for A.
                sibling_trace, _ = report_without_class(db, nas, ip, status, SIBLING)
                assert m3.snapshot(db) == committed
                recovery.backup(db, root / "before-report.db")

            # Prove both paths can dispatch this exact claim before the event.
            with udp.attempt(binary, config, HELD, a) as proc:
                enforcement.send(proc, datagrams.observe(proc, HELD))
                datagrams.reply(HELD, code=lab_disconnect.NAK)
                enforcement.result(proc, "nak")
            with operator(binary, config, HELD, a) as proc:
                seen = inventory.observe(proc, HELD)
                enforcement.send(proc, seen)
                answer(nas, received_request(nas, inventory, HELD, seen), lab_disconnect.NAK)
                expect_result(proc, "nak")

            # Hold both observations until the competing report commits.
            with udp.attempt(binary, config, HELD, a) as direct, \
                    operator(binary, config, HELD, a) as reverse:
                local = datagrams.observe(direct, HELD)
                pinned = inventory.observe(reverse, HELD)
                trace, transport = report_without_class(db, nas, ip, status, HELD if scoped else None)
                enforcement.send(direct, local)
                enforcement.send(reverse, pinned)
                enforcement.result(direct, "ineligible")
                expect_result(reverse, "ineligible")
            datagrams.expect_no_datagram()
            check_no_request(wire)
            with patch.object(lab, "KEY", WIRE_KEY):
                account(nas, m2.INTERIM, SIBLING, b)
            assert datagrams.slots == inventory.grants == {HELD: a, SIBLING: b}
            assert m3.snapshot(db) == committed
            history(binary, db, sibling, old)
            nas.close()

        startup = root
        if scoped:
            startup, expected = restore_session_report(root, trace, sibling_trace)
        with radsec.service(binary, startup, [ip], "preferred", mixed=True), \
                closing(sqlite3.connect(startup / "test.db")) as db, m2.accounting(ip) as send:
            config = udp.control_config(startup, sock)
            if scoped:
                assert recovery.checkpoint(db) == expected
            assert m3.snapshot(db) == committed
            for token, outcome in ((m3.VIEWER, "denied"), (m3.ADMIN, "ineligible")):
                with udp.attempt(binary, config, HELD, a, token=token) as proc:
                    enforcement.result(proc, outcome)
                with operator(binary, config, HELD, a, token=token) as proc:
                    expect_result(proc, outcome)
            datagrams.expect_no_datagram()
            m1.authenticate(root, db, ip, "TLS1.3", expected="reject_revoked")
            fresh = m1.authenticate(root, db, ip, "TLS1.3", cert="b", expected_vlan=20)
            inventory.grants[HELD] = datagrams.slots[HELD] = fresh
            packet = m2.request(m2.START, fresh, session=HELD, addresses=enforcement.SHARED)
            m2.fail_then_retry(db, send, packet, "INSERT ON session_addresses")
            for late in (m2.STOP, m2.START, m2.INTERIM):
                m2.acknowledge(send, m2.request(late, a, session=HELD, addresses=(m2.ROTATED,)))
                enforcement.owners(db, {(NAS, HELD): fresh, (NAS, SIBLING): b})
            old["closed"] = True
            current = diagnostics.event(db, fresh, NAS, family, 20, "TLS1.3")
            history(binary, db, current, sibling, old)
            assert diagnostics.audit(binary, db, m2.ROTATED) == []
            if scoped:
                test = management.Management(binary, startup, [ip])
                test.private.extend((a, b, fresh))
                redacted = [{k: v for k, v in row.items() if k != "nas_id"}
                            for row in (current, sibling, old)]
                with operations.session(test) as reader, operations.session(test, m3.ADMIN) as denied:
                    for address in enforcement.SHARED:
                        denied.search(address, denied=True)
                        assert reader.search(address) == redacted
                    assert reader.search(m2.ROTATED) == []
            assert m3.snapshot(db)[:4] == committed[:4]
            datagrams.expect_no_datagram()
        if scoped:
            with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as original:
                assert recovery.checkpoint(original) == expected
    label = labels[status]
    print(f"IPv{family} {label} over {transport} blocked both pending Disconnects. B retained both grants.")


def exercise(binary, root, ip):
    assert ip in (lab.V4, lab.V6) and not m1.PIPE
    m1.build_peer(root)
    lab.fixtures(root)
    write_config = radsec.write_config

    def configured(directory, *args):
        config = write_config(directory, *args)
        # Use a dedicated NAS public key with a certificate distinct from A and B.
        def fingerprint(name):
            certificate = ssl.PEM_cert_to_DER_cert((directory / f"{name}.pem").read_text())
            return hashlib.sha256(certificate).hexdigest()

        text = config.read_text().replace(fingerprint("a"), fingerprint("mismatch"))
        config.write_text(text + """
[radsec_disconnect]
nas = "lab"
nas_identifier = "lab"
socket = "control.sock"
require_accounting_selectors = true
""")
        return config

    with patch.object(radsec, "write_config", configured), patch.object(radsec, "PORT", RADSEC_PORT):
        for status in (m2.ACCOUNTING_ON, m2.ACCOUNTING_OFF, m2.START, m2.STOP):
            with tempfile.TemporaryDirectory() as directory:
                nas_accounting_change(binary, Path(directory), ip, status)
        with tempfile.TemporaryDirectory() as directory:
            crash_recovery(binary, Path(directory), ip)
        for code in (lab_disconnect.ACK, lab_disconnect.NAK):
            with tempfile.TemporaryDirectory() as directory:
                inflight_reuse(binary, Path(directory), ip, code)

    config = root / "radix.toml"
    path = root / "test.db"
    inventory = Inventory()
    with patch.object(radsec, "write_config", configured), \
            patch.object(radsec, "PORT", RADSEC_PORT), \
            radsec.service(binary, root, [ip], "preferred"), \
            closing(sqlite3.connect(path)) as db, \
            socket.create_connection((ip, radsec.PORT), timeout=5) as wire, \
            socket.create_connection((ip, radsec.PORT), timeout=5) as other_wire, \
            socket.create_connection((ip, radsec.PORT), timeout=5) as stray_wire, \
            patch.object(lab, "KEY", WIRE_KEY):
        control_mode = (root / "control.sock").stat().st_mode
        assert stat.S_ISSOCK(control_mode) and stat.S_IMODE(control_mode) == 0o600
        m3.enroll(root, db)
        nas, other = peer(wire, root), peer(other_wire, root)
        stray = peer(stray_wire, root)
        for session, cert, vlan, stream in ((PRIMARY, "a", 10, nas), (SIBLING, "b", 20, nas),
                                            (HELD, "renewed", 10, nas),
                                            (LOST, "a", 10, other),
                                            (UNBOUND, "a", 10, other)):
            grant = m1.authenticate(root, db, ip, "TLS1.3", cert=cert,
                                    expected_vlan=vlan, send_fn=stream.send)
            inventory.grants[session] = grant
            if session != UNBOUND:
                addresses = enforcement.SHARED if session in (HELD, SIBLING) else ()
                account(stream, m2.START, session, grant, addresses)
        a, b, lost = (inventory.grants[session] for session in (PRIMARY, SIBLING, LOST))

        def begin(session=PRIMARY, **kwargs):
            return operator(binary, config, session, inventory.grants[session], **kwargs)

        with begin() as proc:
            expect_result(proc, "ineligible")
        check_no_request(wire, other_wire, stray_wire)
        m3.revoke(binary, path, expected=2)
        committed = m3.snapshot(db)

        for token in (m3.VIEWER, m3.DISABLED):
            with begin(token=token) as proc:
                expect_result(proc, "denied")
        with begin(UNBOUND) as proc:
            expect_result(proc, "ineligible")
        with begin(SIBLING, device="b") as proc:
            expect_result(proc, "ineligible")
        with begin(selectors=None) as proc:
            expect_result(proc, "ineligible")
        with begin() as proc:
            observation = inventory.observe(proc, PRIMARY)
            enforcement.send(proc, {**observation, "port": "ether2"})
            expect_result(proc, "ineligible")
        with begin() as proc:
            observation = inventory.observe(proc, PRIMARY)
            with db:
                db.execute("UPDATE local_operators SET role='viewer' WHERE id='owner'")
            enforcement.send(proc, observation)
            expect_result(proc, "denied")
        with db:
            db.execute("UPDATE local_operators SET role='admin' WHERE id='owner'")
        check_no_request(wire, other_wire, stray_wire)

        with begin(LOST) as proc:
            observation = inventory.observe(proc, LOST)
            enforcement.send(proc, observation)
            request = received_request(other, inventory, LOST, observation)
            # Another TLS stream for the same pinned NAS cannot complete it.
            answer(stray, request, lab_disconnect.ACK)
            expect_result(proc, "unknown")
        # A lost result neither retransmits on another authenticated stream nor
        # consumes the persistent revocation. Keep B's stream live for the retry.
        check_no_request(wire)
        assert m3.snapshot(db) == committed
        with socket.create_connection((ip, radsec.PORT), timeout=5) as replacement_wire:
            replacement = peer(replacement_wire, root)
            with begin(LOST) as proc:
                observation = inventory.observe(proc, LOST)
                enforcement.send(proc, observation)
                expect_result(proc, "unavailable")
            check_no_request(wire, replacement_wire)
            # A reconnect can serve a new authentication even when the old
            # session has no live control stream.
            m1.authenticate(root, db, ip, "TLS1.3", cert="b", expected_vlan=20,
                            send_fn=replacement.send)
        with begin() as proc:
            observation = inventory.observe(proc, PRIMARY)
            enforcement.send(proc, observation)
            answer(nas, received_request(nas, inventory, PRIMARY, observation),
                   lab_disconnect.NAK)
            expect_result(proc, "nak")
        with begin() as proc:
            observation = inventory.observe(proc, PRIMARY)
            # An Accounting frame starts before Radix sends the Disconnect.
            # Both the Accounting response and the reverse ACK must work.
            interim = m2.request(m2.INTERIM, b, session=SIBLING)
            write(nas, interim[:2])
            enforcement.send(proc, observation)
            request = received_request(nas, inventory, PRIMARY, observation)
            write(nas, interim[2:])
            answer(nas, request, lab_disconnect.ACK)
            del inventory.grants[PRIMARY]
            m2.acknowledge(lambda _: nas.reply(), interim)
            expect_result(proc, "ack")
        assert inventory.grants[SIBLING] == b and PRIMARY not in inventory.grants
        held = inventory.grants[HELD]
        m2.owners(db, (NAS, a), (NAS, b), (NAS, lost), (NAS, held))
        account(nas, m2.STOP, PRIMARY, a)
        m2.owners(db, (NAS, b), (NAS, lost), (NAS, held))
        m1.authenticate(root, db, ip, "TLS1.3", expected="reject_revoked", send_fn=nas.send)
        m1.authenticate(root, db, ip, "TLS1.3", cert="b", expected_vlan=20, send_fn=nas.send)
        assert db.execute("SELECT DISTINCT family,transport FROM auth_traces").fetchall() == [
            (6 if ip == lab.V6 else 4, "radsec")]
        # Prove this binding was dispatchable on the original stream.
        with begin(HELD) as proc:
            prior = inventory.observe(proc, HELD)
            enforcement.send(proc, prior)
            answer(nas, received_request(nas, inventory, HELD, prior), lab_disconnect.NAK)
            expect_result(proc, "nak")
        before = m3.snapshot(db)
    control = root / "control.sock"
    assert not control.exists(), "Initial shutdown left the control socket behind"
    after_restart(binary, root, ip, configured, inventory, before, prior)
    assert not control.exists(), "Graceful shutdown left the control socket behind"
    control.write_text("keep preexisting file\n")
    env = dict(os.environ, RADIX_TEST_SECRET=radsec.NAS_SECRET.decode("ascii"))
    failed = subprocess.run([binary, "--config", config], env=env, capture_output=True, timeout=5)
    assert failed.returncode != 0 and b'"ready"' not in failed.stderr
    assert control.read_text() == "keep preexisting file\n"
    print(f"{ip}: live reverse RadSec ACK, NAK, loss, role checks and accounting passed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--family", choices=("4", "6"))
    args = parser.parse_args()
    if m1.PIPE or not __debug__:
        raise SystemExit("This test requires assertions and TCP loopback")
    addresses = {"4": [lab.V4], "6": [lab.V6]}.get(args.family, [lab.V4, lab.V6])
    for address in addresses:
        with tempfile.TemporaryDirectory() as directory:
            exercise(args.binary.resolve(), Path(directory), address)
