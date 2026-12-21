"""Exercise operator-approved UDP Disconnect on synthetic loopback peers."""
import argparse
from contextlib import closing, contextmanager
from functools import partial
import os
from pathlib import Path
import select
import shutil
import socket
import sqlite3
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
import recovery
from m0 import ZERO, attr


NAS = "lab"
NAS_IDENTIFIER = "lab"
PRIMARY = b"synthetic-session-a"
LOST = b"synthetic-session-a-lost"
RACE = b"synthetic-session-a-race\x00\xff"
BOUND_PORT = b"synthetic-session-a-bound-port"
SIBLING = b"synthetic-session-b"
PORT = "ether3"
SELECTORS = dict(nas_port=17, calling_station_id="02-00-00-00-00-03",
                 user_name="synthetic-client-a")


def endpoint(ip, port):
    return f"[{ip}]:{port}" if ip == lab.V6 else f"{ip}:{port}"


@contextmanager
def attempt(binary, config, session, grant, *, token=m3.ADMIN, device=m3.DEVICE,
            selectors=None, nas=NAS):
    env = dict(os.environ, RADIX_TEST_SECRET=lab.KEY.decode("ascii"))
    args = [binary, "disconnect-session", "--config", config]
    with subprocess.Popen(args, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE) as proc:
        try:
            intent = dict(token=token.hex(), device=device, nas=nas, session=session.hex(),
                          grant=grant.decode(), port=PORT)
            if selectors is not None:
                intent["selectors"] = selectors
            enforcement.send(proc, intent)
            yield proc
            assert proc.poll() is not None, "Missing Disconnect result"
            assert not proc.stdout.read() and not proc.stderr.read()
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()


def selector_attributes(selectors):
    return (attr(5, selectors["nas_port"].to_bytes(4, "big"))
            + attr(87, PORT.encode())
            + attr(31, selectors["calling_station_id"].encode())
            + attr(1, selectors["user_name"].encode()))


class Peer:
    """Provide an independent session inventory and answer only exact requests."""

    def __init__(self, sock, ip, slots, *, nas=NAS):
        self.nas = nas
        self.sock = sock
        self.ip = ip
        self.slots = slots.copy()
        self.ids = set()
        self.nonces = set()

    def observe(self, proc, session):
        message = enforcement.receive(proc)
        nonce = message.get("id")
        assert message == dict(event="observe", id=nonce)
        assert len(nonce) == 32 and len(bytes.fromhex(nonce)) == 16 and nonce not in self.ids
        self.ids.add(nonce)
        return dict(id=nonce, nas=self.nas, nas_identifier=NAS_IDENTIFIER, session=session.hex(),
                    grant=self.slots.get(session, b"").decode(), port=PORT)

    def request(self, session, selectors=None):
        wire, sender = self.sock.recvfrom(4096)
        assert sender[0] == self.ip
        first = attr(32, NAS_IDENTIFIER.encode()) + attr(44, session)
        if selectors is not None:
            first += selector_attributes(selectors)
        rest = wire[20:]
        assert rest.startswith(first)
        proxy = rest[len(first):]
        assert proxy[:2] == b"\x21\x12"
        nonce = proxy[2:18]
        assert len(nonce) == 16 and nonce not in self.nonces
        self.nonces.add(nonce)
        attrs = first + attr(33, nonce)
        assert wire == lab_disconnect._frame(40, wire[1], attrs, ZERO, lab.KEY)
        assert session in self.slots
        return wire, sender, attr(33, nonce)

    def process_selected(self, session, inventory, *, drop=False):
        # Validate A's exact request, then compare the on-wire attributes
        # with the current occupant. The CLI's local grant is absent on UDP.
        wire, sender, proxy = self.request(session, SELECTORS)
        current = inventory[self.slots[session]]
        target = attr(32, NAS_IDENTIFIER.encode()) + attr(44, session) + selector_attributes(current)
        if wire[20:].startswith(target + proxy):
            del self.slots[session]
            code = lab_disconnect.ACK
        else:
            code = lab_disconnect.NAK
        response = lab_disconnect._frame(code, wire[1], proxy, wire[4:20], lab.KEY)
        if not drop:
            self.sock.sendto(response, sender)
        return code

    def prepare_reply(self, session, code, *, selectors=None, remove=True):
        wire, sender, proxy = self.request(session, selectors)
        response = lab_disconnect._frame(code, wire[1], proxy, wire[4:20], lab.KEY)
        if code == lab_disconnect.ACK and remove:
            del self.slots[session]
        return response, sender

    def reply(self, session, *, code=lab_disconnect.ACK, hold=False, selectors=None, remove=True):
        response, sender = self.prepare_reply(session, code, selectors=selectors, remove=remove)
        if hold:
            return response
        self.sock.sendto(response, sender)

    def deliver_late(self, session, response):
        # Deliberately deliver the old datagram to the new CLI socket. Do not
        # rely on the OS reusing the previous attempt's ephemeral port.
        _, sender, proxy = self.request(session)
        assert response[20:20 + len(proxy)] != proxy
        self.sock.sendto(response, sender)

    def expect_no_datagram(self):
        assert not select.select([self.sock], [], [], 0)[0], "Unexpected Disconnect datagram"


def check_accounting_selectors(binary, config, peer, grant):
    with attempt(binary, config, BOUND_PORT, grant) as proc:
        enforcement.result(proc, "ineligible")
    peer.expect_no_datagram()

    with attempt(binary, config, BOUND_PORT, grant, selectors=SELECTORS) as proc:
        enforcement.send(proc, peer.observe(proc, BOUND_PORT))
        enforcement.result(proc, "ineligible")
    peer.expect_no_datagram()

    mismatches = (dict(nas_port=18), dict(calling_station_id="02-00-00-00-00-04"),
                  dict(user_name="synthetic-client-b"))
    for mismatch in mismatches:
        with attempt(binary, config, BOUND_PORT, grant, selectors=SELECTORS) as proc:
            observation = peer.observe(proc, BOUND_PORT)
            enforcement.send(proc, {**observation, "selectors": {**SELECTORS, **mismatch}})
            enforcement.result(proc, "ineligible")
        peer.expect_no_datagram()

    with attempt(binary, config, BOUND_PORT, grant, selectors=SELECTORS) as proc:
        observation = peer.observe(proc, BOUND_PORT)
        enforcement.send(proc, {**observation, "selectors": SELECTORS})
        assert peer.process_selected(BOUND_PORT, {grant: SELECTORS}) == lab_disconnect.ACK
        enforcement.result(proc, "ack")
    peer.expect_no_datagram()


def check_history(binary, db, ip, slots, replacements=None):
    # Both devices reported the same addresses. Order by the original grant
    # trace, independently of the order in which the NAS sent its Starts.
    family = 6 if ip == lab.V6 else 4
    rows = []
    for session, grant in slots.items():
        revoked = session != SIBLING
        event = diagnostics.event(db, grant, NAS, family, 10 if revoked else 20, "TLS1.2")
        event.update(revoked=revoked, closed=revoked and replacements is not None)
        rows.append(event)
    if replacements is not None:
        for grant in replacements.values():
            rows.append(diagnostics.event(db, grant, NAS, family, 20, "TLS1.2"))
    rows.sort(key=lambda row: row["trace_id"], reverse=True)
    for token in (m3.VIEWER, m3.ADMIN):
        for address in enforcement.SHARED:
            assert diagnostics.audit(binary, db, address, token=token) == rows
        assert diagnostics.audit(binary, db, m2.ROTATED, token=token) == []
    return rows


def restore_bindings(root, target, slots, replacements, checkpoint):
    """Reject stale and swapped ownership even when revocations match."""
    stale = root / "before-reuse.db"
    current = root / "after-reuse.db"
    swapped = root / "swapped.db"
    expected = {(NAS, SIBLING): slots[SIBLING], (NAS, LOST): replacements[LOST],
                (NAS, RACE): replacements[RACE]}
    with closing(sqlite3.connect(stale.as_uri() + "?mode=ro", uri=True)) as old, \
            closing(sqlite3.connect(current.as_uri() + "?mode=ro", uri=True)) as new:
        # Both copies have the same revocations, audit log and outbox.
        assert m3.snapshot(old)[:4] == m3.snapshot(new)[:4]
        m2.owners(old, (NAS, slots[SIBLING]), (NAS, replacements[LOST]), (NAS, slots[RACE]))
        enforcement.owners(new, expected)
        recovery.backup(new, swapped)
        # In a disposable copy, swap the two active session tokens in both
        # tables. The grant set, audit log and acceptance traces still match.
        with closing(sqlite3.connect(swapped)) as wrong:
            wrong.execute("PRAGMA foreign_keys=ON")
            tokens = dict(wrong.execute("SELECT grant_id,acct_session_id FROM online_sessions"))
            left, right = (tokens[replacements[key].decode()] for key in (LOST, RACE))
            with wrong:
                for session, token in ((LOST, "temporary"), (RACE, left), (LOST, right)):
                    for table in ("online_sessions", "accounting_bindings"):
                        assert wrong.execute(f"UPDATE {table} SET acct_session_id=? WHERE grant_id=?",
                                             (token, replacements[session].decode())).rowcount == 1
            assert wrong.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
            assert not wrong.execute("PRAGMA foreign_key_check").fetchall()
            assert m3.snapshot(wrong)[:4] == m3.snapshot(new)[:4]
            enforcement.owners(wrong, {**expected, (NAS, LOST): replacements[RACE],
                                       (NAS, RACE): replacements[LOST]})
    for candidate in (stale, swapped):
        assert not recovery.restore(candidate, target, checkpoint)
        assert not list(target.parent.iterdir())
    assert recovery.restore(current, target, checkpoint)


def check_restored_history(binary, restored, db, peer, slots, replacements):
    # Prove each session still maps to its own grant even though all three
    # have the same original host addresses. Never select a target by IP.
    observations = {SIBLING: "192.0.2.31", LOST: "2001:db8:30::2", RACE: "2001:db8:30::3"}
    with m2.accounting(peer.ip) as send:
        for session, address in observations.items():
            grant = peer.slots[session]
            m2.acknowledge(send, m2.request(m2.INTERIM, grant, session=session, addresses=(address,)))
    rows = check_history(binary, db, peer.ip, slots, replacements)
    # MCP omits the NAS alias even when the CLI viewer can see it.
    expected = [{k: v for k, v in row.items() if k != "nas_id"} for row in rows]
    test = management.Management(binary, restored, [peer.ip])
    test.private.extend([*slots, *slots.values(), *replacements.values()])
    test.private.extend(address.encode() for address in observations.values())
    before = recovery.checkpoint(db)
    with operations.session(test) as reader, operations.session(test, m3.ADMIN) as admin:
        for address in enforcement.SHARED:
            assert reader.search(address) == expected
            admin.search(address, denied=True)
        assert reader.search(m2.ROTATED) == []
        for session, address in observations.items():
            grant = peer.slots[session]
            m2.addresses(db, grant, *enforcement.SHARED, address)
            row = diagnostics.event(db, grant, NAS, 6 if peer.ip == lab.V6 else 4, 20, "TLS1.2")
            assert diagnostics.audit(binary, db, address) == [row]
            del row["nas_id"]
            assert reader.search(address) == [row]
    assert recovery.checkpoint(db) == before


def restore_after_reuse(binary, root, peer, slots, replacements, checkpoint, *, selectors=None):
    """Recover B's current bindings before enabling any operator action."""
    ip = peer.ip
    restored = root / "restored"
    restored.mkdir(mode=0o700)
    restore_bindings(root, restored / "test.db", slots, replacements, checkpoint)
    for name in ("server.pem", "server.key", "ca.pem", "disconnect.toml"):
        shutil.copy(root / name, restored)
    config = restored / "disconnect.toml"
    with lab.server(binary, restored, [ip], port=lab.PORT, fragment_size=300) as db:
        assert recovery.checkpoint(db) == checkpoint
        pending = m3.snapshot(db)[:4]
        expected = {(NAS, session): grant for session, grant in peer.slots.items()}
        enforcement.owners(db, expected)
        for session in replacements:
            for token, result in ((m3.VIEWER, "denied"), (m3.ADMIN, "ineligible")):
                with attempt(binary, config, session, slots[session], token=token,
                             selectors=selectors) as proc:
                    enforcement.result(proc, result)
                peer.expect_no_datagram()
            for status in (m2.STOP, m2.START, m2.INTERIM):
                addresses = (m2.ROTATED,) if status == m2.INTERIM else ()
                with m2.accounting(ip) as send:
                    m2.acknowledge(send, m2.request(status, slots[session], session=session,
                                                   addresses=addresses))
                enforcement.owners(db, expected)
                m2.addresses(db, slots[session], *enforcement.SHARED, expired=True)
        check_restored_history(binary, restored, db, peer, slots, replacements)

        def authenticate(cert, **options):
            return m1.authenticate(root, db, ip, "TLS1.2", cert=cert, **options)

        enforcement.fresh_decisions(db, 6 if ip == lab.V6 else 4, NAS, expected,
                                    ("a", "renewed"), authenticate)
        assert m3.snapshot(db)[:4] == pending
        peer.expect_no_datagram()
    print(f"{ip}: stale ownership refused, restored CLI and MCP retained all three B grants")


def control_config(root, control, *, nas=NAS):
    ip, port = control.getsockname()[:2]
    assert ip in (lab.V4, lab.V6) and port
    assert nas in (NAS, "other")
    config = root / ("disconnect.toml" if nas == NAS else "other.toml")
    config.write_text((root / "radix.toml").read_text() + f"""
[udp_disconnect]
nas = "{nas}"
nas_identifier = "{NAS_IDENTIFIER}"
bind = "{endpoint(ip, 0)}"
endpoint = "{endpoint(ip, port)}"
""")
    return config


def restore_accounting(root, expected, affected, unaffected, status):
    """Refuse a missing event and a valid SQLite copy attributing it to the wrong NAS."""
    stale = root / "before-event.db"
    current = root / "after-event.db"
    changed = root / "other-source.db"
    restored = root / "restored"
    restored.mkdir(mode=0o700)
    target = restored / "test.db"
    with closing(sqlite3.connect(current.as_uri() + "?mode=ro", uri=True)) as good, \
            closing(sqlite3.connect(stale.as_uri() + "?mode=ro", uri=True)) as old:
        assert recovery.checkpoint(good) == expected
        assert recovery.bindings(old) == recovery.bindings(good)
        assert not old.execute("SELECT 1 FROM auth_traces WHERE acct_status IN (7,8)").fetchall()
        recovery.backup(good, changed)
        with closing(sqlite3.connect(changed)) as wrong:
            wrong.execute("PRAGMA foreign_keys=ON")
            with wrong:
                assert wrong.execute("""UPDATE auth_traces SET nas_id=?,family=?
                    WHERE nas_id=? AND acct_status=? AND session_token IS NULL""",
                    (unaffected, 4 if unaffected == NAS else 6, affected, status)).rowcount == 1
            assert wrong.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
            assert not wrong.execute("PRAGMA foreign_key_check").fetchall()
            assert recovery.bindings(wrong) == recovery.bindings(good)
            assert recovery.trace_sequence(wrong) == recovery.trace_sequence(good)
    for candidate in (stale, changed):
        assert not recovery.restore(candidate, target, expected)
        assert not list(restored.iterdir())
    assert recovery.restore(current, target, expected)
    return restored


def scoped_accounting(binary, root, status):
    """Both peers report the same NAS-Identifier, session bytes and addresses."""
    assert not m1.PIPE and status in (m2.ACCOUNTING_ON, m2.ACCOUNTING_OFF)
    m1.build_peer(root)
    lab.fixtures(root)
    hosts = {NAS: lab.V4, "other": lab.V6}
    affected, unaffected = (NAS, "other") if status == m2.ACCOUNTING_ON else ("other", NAS)
    options = dict(ips=list(hosts.values()), separate_nas=True, fragment_size=300, port=18146)
    grants, rows, peers, configs = {}, {}, {}, {}

    def start(nas, token=m3.ADMIN):
        return attempt(binary, configs[nas], RACE, grants[nas, RACE], token=token, nas=nas)

    def quiet():
        for peer in peers.values():
            peer.expect_no_datagram()

    with patch.object(lab, "PORT", options["port"]), \
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as v4, \
            socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as v6:
        with lab.server(binary, root, **options, crash=True) as db:
            m3.enroll(root, db)
            for nas, sock in ((NAS, v4), ("other", v6)):
                ip = hosts[nas]
                sock.bind((ip, 0))
                sock.settimeout(4)
                configs[nas] = control_config(root, sock, nas=nas)
                slots = {}
                for session, cert, vlan in ((RACE, "a", 10), (SIBLING, "b", 20)):
                    grant = m1.authenticate(root, db, ip, "TLS1.3", cert=cert, expected_vlan=vlan)
                    slots[session] = grants[nas, session] = grant
                    enforcement.record(ip, (nas, session), m2.START, grant)
                    rows[nas, session] = diagnostics.event(
                        db, grant, nas, 6 if ip == lab.V6 else 4, vlan, "TLS1.3")
                peers[nas] = Peer(sock, ip, slots, nas=nas)
            m3.revoke(binary, root / "test.db", expected=2)
            for nas in hosts:
                rows[nas, RACE]["revoked"] = True
            committed = m3.snapshot(db)
            enforcement.owners(db, grants)
            recovery.backup(db, root / "before-event.db")

            # Both commands pass the initial check. Only the reporting NAS
            # loses eligibility between observation and the final read.
            with start(affected) as blocked, start(unaffected) as allowed:
                first = peers[affected].observe(blocked, RACE)
                second = peers[unaffected].observe(allowed, RACE)
                with m2.accounting(hosts[affected]) as send:
                    m2.fail_then_retry(db, send, m2.request(status, session=None),
                                       "INSERT ON auth_traces")
                assert db.execute("""SELECT nas_id,acct_status,session_token FROM auth_traces
                                     WHERE acct_status IN (7,8)""").fetchall() == [(affected, status, None)]
                enforcement.send(blocked, first)
                enforcement.send(allowed, second)
                peers[unaffected].reply(RACE, code=lab_disconnect.NAK)
                enforcement.result(allowed, "nak")
                enforcement.result(blocked, "ineligible")
            quiet()
            assert m3.snapshot(db) == committed
            checkpoint = recovery.checkpoint(db)
            recovery.backup(db, root / "after-event.db")
            with start(unaffected) as proc:
                prior = peers[unaffected].observe(proc, RACE)
                enforcement.send(proc, prior)
                delayed = peers[unaffected].reply(RACE, code=lab_disconnect.NAK, hold=True)
                enforcement.result(proc, "unknown")
            quiet()
            assert recovery.checkpoint(db) == checkpoint

        with lab.server(binary, root, **options) as db:
            assert recovery.checkpoint(db) == checkpoint
            with start(affected) as proc:
                enforcement.result(proc, "ineligible")
            quiet()

        restored = restore_accounting(root, checkpoint, affected, unaffected, status)
        for name in ("server.pem", "server.key", "ca.pem"):
            shutil.copy(root / name, restored)
        with lab.server(binary, restored, **options) as db:
            assert recovery.checkpoint(db) == checkpoint
            for nas, peer in peers.items():
                configs[nas] = control_config(restored, peer.sock, nas=nas)
                with start(nas, m3.VIEWER) as proc:
                    enforcement.result(proc, "denied")
            with start(affected) as proc:
                enforcement.result(proc, "ineligible")
            with start(unaffected) as proc:
                peers[unaffected].observe(proc, RACE)
                enforcement.send(proc, prior)
                enforcement.result(proc, "unknown")
            quiet()
            with start(unaffected) as proc:
                enforcement.send(proc, peers[unaffected].observe(proc, RACE))
                peers[unaffected].deliver_late(RACE, delayed)
                enforcement.result(proc, "unknown")
            quiet()
            assert recovery.checkpoint(db) == checkpoint
            assert grants == {(nas, sid): grant for nas, peer in peers.items()
                              for sid, grant in peer.slots.items()}
            with start(unaffected) as proc:
                enforcement.send(proc, peers[unaffected].observe(proc, RACE))
                peers[unaffected].reply(RACE)
                enforcement.result(proc, "ack")
            quiet()
            assert m3.snapshot(db) == committed
            assert RACE not in peers[unaffected].slots
            assert peers[affected].slots[RACE] == grants[affected, RACE]

            # The same session bytes and even a valid signature from the
            # other source cannot close either grant.
            removed = grants[unaffected, RACE]
            enforcement.record(hosts[affected], (affected, RACE), m2.STOP, removed)
            enforcement.owners(db, grants)
            with m2.accounting(hosts[unaffected]) as send:
                m2.fail_then_retry(db, send, m2.request(m2.STOP, removed, session=RACE),
                                   "UPDATE ON accounting_bindings")
            rows[unaffected, RACE]["closed"] = True
            remaining = {(nas, sid): grant for nas, peer in peers.items()
                         for sid, grant in peer.slots.items()}
            for nas, ip in hosts.items():
                enforcement.record(ip, (nas, SIBLING), m2.INTERIM, grants[nas, SIBLING])
                enforcement.owners(db, remaining)
                m2.addresses(db, grants[nas, SIBLING], *enforcement.SHARED)
                m1.authenticate(root, db, ip, "TLS1.3", expected="reject_revoked")
                m1.authenticate(root, db, ip, "TLS1.3", cert="b", expected_vlan=20)
            assert m3.snapshot(db)[:4] == committed[:4]
            history = sorted(rows.values(), key=lambda row: row["trace_id"], reverse=True)
            public = [{k: v for k, v in row.items() if k != "nas_id"} for row in history]
            test = management.Management(binary, restored, options["ips"])
            test.private.extend([RACE, SIBLING, *grants.values()])
            before = recovery.checkpoint(db)
            with operations.session(test) as reader, operations.session(test, m3.ADMIN) as admin:
                for address in enforcement.SHARED:
                    for token in (m3.ADMIN, m3.VIEWER):
                        assert diagnostics.audit(binary, db, address, token=token) == history
                    assert reader.search(address) == public
                    admin.search(address, denied=True)
            assert recovery.checkpoint(db) == before
            quiet()
        with closing(sqlite3.connect((root / "test.db").as_uri() + "?mode=ro", uri=True)) as source:
            assert recovery.checkpoint(source) == checkpoint
    print(f"Status {status} restore rejected two backups. Late NAK ignored. "
          f"Stop retry closed only A on {unaffected}.")
    print(f"Accounting status {status} blocked only {affected}. Both B bindings survived restart.")


def replace_before_reply(peer, proc, session, grant, db, *, deliver):
    # The synthetic NAS has acted on A. Keep the original response and socket
    # destination while B takes the slot, before the CLI learns the outcome.
    response, sender = peer.prepare_reply(session, lab_disconnect.ACK)
    peer.slots[session] = grant
    enforcement.record(peer.ip, (NAS, session), m2.START, grant)
    enforcement.owners(db, {(NAS, key): value for key, value in peer.slots.items()})
    assert proc.poll() is None and not select.select([proc.stdout], [], [], 0)[0]
    if deliver:
        peer.sock.sendto(response, sender)
    enforcement.result(proc, "ack" if deliver else "unknown")
    peer.expect_no_datagram()


def replace_before_processing(peer, proc, session, grant, db, *, deliver):
    # Wait for the datagram to reach the receive queue. Do not consume it
    # until the synthetic NAS has reassigned the same opaque session ID.
    assert select.select([peer.sock], [], [], 4)[0]
    previous = peer.slots[session]
    enforcement.owners(db, {(NAS, key): value for key, value in peer.slots.items()})
    changed = (dict(calling_station_id="02-00-00-00-00-04") if deliver
               else dict(user_name="synthetic-client-b"))
    inventory = {previous: SELECTORS, grant: {**SELECTORS, **changed}}
    before = m3.snapshot(db)
    peer.slots[session] = grant
    assert proc.poll() is None
    assert peer.process_selected(session, inventory, drop=not deliver) == lab_disconnect.NAK
    enforcement.result(proc, "nak" if deliver else "unknown")
    peer.expect_no_datagram()
    assert peer.slots[session] == grant and m3.snapshot(db) == before
    return inventory[grant]


def inflight_reuse(binary, root, ip, control, *, queued=False):
    """Exercise reuse on either side of the synthetic NAS decision."""
    root.mkdir(mode=0o700)
    m1.build_peer(root)
    lab.fixtures(root)
    slots, replacements = {}, {}
    with lab.server(binary, root, [ip], port=lab.PORT, fragment_size=300, crash=True) as db:
        m3.enroll(root, db)
        for session, cert, vlan in ((LOST, "a", 10), (RACE, "renewed", 10), (SIBLING, "b", 20)):
            slots[session] = m1.authenticate(root, db, ip, "TLS1.2", cert=cert, expected_vlan=vlan)
            enforcement.record(ip, (NAS, session), m2.START, slots[session])
        for session in (LOST, RACE):
            replacements[session] = m1.authenticate(root, db, ip, "TLS1.2", cert="b", expected_vlan=20)
        peer = Peer(control, ip, slots)
        config = control_config(root, control)
        selectors = SELECTORS if queued else None
        if queued:
            config.write_text(config.read_text() + "require_accounting_selectors = true\n")
        m3.revoke(binary, root / "test.db", expected=2)
        committed = m3.snapshot(db)[:4]
        check_history(binary, db, ip, slots)

        for session, name in ((LOST, "before-reuse.db"), (RACE, "after-reuse.db")):
            start = partial(attempt, binary, config, session, slots[session], selectors=selectors)
            with start(token=m3.VIEWER) as proc:
                enforcement.result(proc, "denied")
            peer.expect_no_datagram()
            with start() as proc:
                observed = peer.observe(proc, session)
                assert observed["grant"] == slots[session].decode()
                if queued:
                    enforcement.send(proc, {**observed, "selectors": selectors})
                    current = replace_before_processing(peer, proc, session, replacements[session],
                                                        db, deliver=session == RACE)
                else:
                    enforcement.send(proc, observed)
                    replace_before_reply(peer, proc, session, replacements[session], db,
                                         deliver=session == RACE)
            if queued:
                # A is still in accounting. A new observation already shows B.
                with start() as proc:
                    observed = peer.observe(proc, session)
                    assert observed["grant"] == replacements[session].decode()
                    enforcement.send(proc, {**observed, "selectors": current})
                    enforcement.result(proc, "ineligible")
                peer.expect_no_datagram()
                enforcement.record(ip, (NAS, session), m2.START, replacements[session])
            with start() as proc:
                enforcement.result(proc, "ineligible")
            peer.expect_no_datagram()
            assert m3.snapshot(db)[:4] == committed
            enforcement.owners(db, {(NAS, key): value for key, value in peer.slots.items()})
            recovery.backup(db, root / name)
        assert peer.slots == {SIBLING: slots[SIBLING], **replacements}
        check_history(binary, db, ip, slots, replacements)
        checkpoint = recovery.checkpoint(db)
    restore_after_reuse(binary, root, peer, slots, replacements, checkpoint, selectors=selectors)
    stack = "IPv6" if ip == lab.V6 else "IPv4"
    if queued:
        print(f"{stack} Synthetic NAS rejected both queued UDP requests. One NAK lost, one verified.")
    else:
        print(f"{stack} B took both UDP slots before timeout and ACK. Restore preserved all three bindings.")


def scenario(binary, root, ip):
    assert ip in (lab.V4, lab.V6) and not m1.PIPE
    m1.build_peer(root)
    lab.fixtures(root)
    family = socket.AF_INET6 if ip == lab.V6 else socket.AF_INET
    # Keep the ordinary auth and accounting listeners separate from the usual lab ports.
    auth_port = 18146
    with patch.object(lab, "PORT", auth_port), socket.socket(family, socket.SOCK_DGRAM) as control:
        control.bind((ip, 0))
        control.settimeout(4)
        with lab.server(binary, root, [ip], port=auth_port, fragment_size=300, crash=True) as db:
            m3.enroll(root, db)
            slots = {}
            for session, cert, vlan in ((PRIMARY, "a", 10), (LOST, "a", 10),
                                        (RACE, "renewed", 10),
                                        (BOUND_PORT, "a", 10), (SIBLING, "b", 20)):
                grant = slots[session] = m1.authenticate(root, db, ip, "TLS1.2", cert=cert,
                                                         expected_vlan=vlan)
                enforcement.record(ip, (NAS, session), m2.START, grant)
            # Accept B's additional grants now but delay both accounting Starts.
            replacements = {key: m1.authenticate(root, db, ip, "TLS1.2", cert="b",
                                                   expected_vlan=20) for key in (LOST, RACE)}
            peer = Peer(control, ip, slots)
            config = control_config(root, control)

            def start(session=PRIMARY, **options):
                return attempt(binary, config, session, slots[session], **options)

            with start() as proc:
                enforcement.result(proc, "ineligible")
            peer.expect_no_datagram()
            m3.revoke(binary, root / "test.db", expected=2)
            committed = m3.snapshot(db)

            for token in (m3.VIEWER, m3.DISABLED):
                with start(token=token) as proc:
                    enforcement.result(proc, "denied")
                peer.expect_no_datagram()
            with start(SIBLING) as proc:
                enforcement.result(proc, "ineligible")
            peer.expect_no_datagram()
            with start(BOUND_PORT, selectors=SELECTORS) as proc:
                enforcement.result(proc, "ineligible")
            peer.expect_no_datagram()

            with start() as proc:
                stale = peer.observe(proc, PRIMARY)
                enforcement.send(proc, {**stale, "port": "ether2"})
                enforcement.result(proc, "ineligible")
            peer.expect_no_datagram()
            with start() as proc:
                peer.observe(proc, PRIMARY)
                enforcement.send(proc, stale)
                enforcement.result(proc, "unknown")
            peer.expect_no_datagram()

            with start() as proc:
                observed = peer.observe(proc, PRIMARY)
                with db:
                    db.execute("UPDATE local_operators SET role='viewer' WHERE id='owner'")
                enforcement.send(proc, observed)
                enforcement.result(proc, "denied")
            peer.expect_no_datagram()
            with db:
                db.execute("UPDATE local_operators SET role='admin' WHERE id='owner'")

            with start(LOST) as proc:
                prior = peer.observe(proc, LOST)
                enforcement.send(proc, prior)
                old_ack = peer.reply(LOST, hold=True)
                enforcement.result(proc, "unknown")
            peer.expect_no_datagram()
            assert LOST not in peer.slots and peer.slots[SIBLING] == slots[SIBLING]
            with start(LOST) as proc:
                enforcement.send(proc, peer.observe(proc, LOST))
                enforcement.result(proc, "ineligible")
            peer.expect_no_datagram()

            with start() as proc:
                enforcement.send(proc, peer.observe(proc, PRIMARY))
                old_nak = peer.reply(PRIMARY, code=lab_disconnect.NAK, hold=True)
                enforcement.result(proc, "unknown")
            peer.expect_no_datagram()
            assert peer.slots[PRIMARY] == slots[PRIMARY] and m3.snapshot(db) == committed
            check_history(binary, db, ip, slots)

        # The server died without a Stop. B took the slot while it was down.
        peer.slots[LOST] = replacements[LOST]
        with lab.server(binary, root, [ip], port=auth_port, fragment_size=300) as db:
            assert m3.snapshot(db) == committed
            check_history(binary, db, ip, slots)
            with start(token=m3.VIEWER) as proc:
                enforcement.result(proc, "denied")
            peer.expect_no_datagram()
            with start(LOST) as proc:
                peer.observe(proc, LOST)
                enforcement.send(proc, prior)
                enforcement.result(proc, "unknown")
            peer.expect_no_datagram()
            with start(LOST) as proc:
                enforcement.send(proc, peer.observe(proc, LOST))
                enforcement.result(proc, "ineligible")
            peer.expect_no_datagram()

            # Neither a different session's ACK nor the same session's NAK
            # can settle a new request. B's delayed Start has yet to arrive.
            before = peer.slots.copy()
            for delayed in (old_ack, old_nak):
                with start() as proc:
                    enforcement.send(proc, peer.observe(proc, PRIMARY))
                    peer.deliver_late(PRIMARY, delayed)
                    enforcement.result(proc, "unknown")
                peer.expect_no_datagram()
                assert peer.slots == before and m3.snapshot(db) == committed

            with start() as proc:
                enforcement.send(proc, peer.observe(proc, PRIMARY))
                peer.reply(PRIMARY, code=lab_disconnect.NAK)
                enforcement.result(proc, "nak")
            peer.expect_no_datagram()
            assert peer.slots[PRIMARY] == slots[PRIMARY]
            with start() as proc:
                enforcement.send(proc, peer.observe(proc, PRIMARY))
                peer.reply(PRIMARY)
                enforcement.result(proc, "ack")
            peer.expect_no_datagram()
            survivors = {SIBLING: slots[SIBLING], LOST: replacements[LOST], RACE: slots[RACE]}
            assert peer.slots == {**survivors, BOUND_PORT: slots[BOUND_PORT]}

            enriched = root / "disconnect-accounting.toml"
            enriched.write_text(config.read_text() + "require_accounting_selectors = true\n")
            check_accounting_selectors(binary, enriched, peer, slots[BOUND_PORT])
            assert peer.slots == survivors
            assert m3.snapshot(db) == committed, "CLI altered accounting state without a NAS Stop"
            check_history(binary, db, ip, slots)
            for session in (PRIMARY, BOUND_PORT):
                enforcement.record(ip, (NAS, session), m2.STOP, slots[session])
            enforcement.record(ip, (NAS, LOST), m2.START, replacements[LOST])
            recovery.backup(db, root / "before-reuse.db")

            # A valid observation becomes stale while the controller is waiting.
            # Even matching port selectors cannot override the newer binding.
            with attempt(binary, enriched, RACE, slots[RACE], selectors=SELECTORS) as proc:
                observed = peer.observe(proc, RACE)
                peer.slots[RACE] = replacements[RACE]
                enforcement.record(ip, (NAS, RACE), m2.START, replacements[RACE])
                enforcement.send(proc, {**observed, "selectors": SELECTORS})
                enforcement.result(proc, "ineligible")
            peer.expect_no_datagram()
            expected = {SIBLING: slots[SIBLING], **replacements}
            assert peer.slots == expected
            for session in replacements:
                for status in (m2.STOP, m2.START):
                    enforcement.record(ip, (NAS, session), status, slots[session])
                    m2.owners(db, *((NAS, grant) for grant in expected.values()))
                with m2.accounting(ip) as send:
                    late = m2.request(m2.INTERIM, slots[session], session=session,
                                      addresses=(m2.ROTATED,))
                    m2.acknowledge(send, late)
                m2.owners(db, *((NAS, grant) for grant in expected.values()))
                with start(session) as proc:
                    enforcement.result(proc, "ineligible")
                peer.expect_no_datagram()
                m2.addresses(db, slots[session], *enforcement.SHARED, expired=True)
            for grant in expected.values():
                m2.addresses(db, grant, *enforcement.SHARED)
            check_history(binary, db, ip, slots, replacements)
            assert m3.snapshot(db)[:4] == committed[:4]
            m1.authenticate(root, db, ip, "TLS1.2", expected="reject_revoked")
            m1.authenticate(root, db, ip, "TLS1.2", cert="renewed", expected="reject_revoked")
            m1.authenticate(root, db, ip, "TLS1.2", cert="b", expected_vlan=20)
            checkpoint = recovery.checkpoint(db)
            recovery.backup(db, root / "after-reuse.db")
        restore_after_reuse(binary, root, peer, slots, replacements, checkpoint)
        inflight_reuse(binary, root / "inflight", ip, control)
        inflight_reuse(binary, root / "queued", ip, control, queued=True)
    stack = "IPv6" if ip == lab.V6 else "IPv4"
    print(f"UDP Disconnect over {stack}: exact ACK, NAK, lost reply and accounting selectors passed")
    print(f"{stack} restart and reassignment preserved B without a second Disconnect")
    print(f"{stack} late UDP ACK and NAK left fresh attempts unknown and B's history intact")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    args = parser.parse_args()
    if m1.PIPE or not __debug__:
        raise SystemExit("This test requires assertions and UDP loopback")
    for status in (m2.ACCOUNTING_ON, m2.ACCOUNTING_OFF):
        with tempfile.TemporaryDirectory() as directory:
            scoped_accounting(args.binary.resolve(), Path(directory), status)
    for ip in (lab.V4, lab.V6):
        with tempfile.TemporaryDirectory() as directory:
            scenario(args.binary.resolve(), Path(directory), ip)
