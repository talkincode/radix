"""Exercise operator-approved UDP Disconnect on synthetic loopback peers."""
import argparse
from contextlib import contextmanager
import os
from pathlib import Path
import select
import socket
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
            selectors=None):
    env = dict(os.environ, RADIX_TEST_SECRET=lab.KEY.decode("ascii"))
    args = [binary, "disconnect-session", "--config", config]
    with subprocess.Popen(args, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE) as proc:
        try:
            intent = dict(token=token.hex(), device=device, nas=NAS, session=session.hex(),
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


class Peer:
    """Provide an independent session inventory and answer only exact requests."""

    def __init__(self, sock, ip, slots):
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
        return dict(id=nonce, nas=NAS, nas_identifier=NAS_IDENTIFIER, session=session.hex(),
                    grant=self.slots.get(session, b"").decode(), port=PORT)

    def request(self, session, selectors=None):
        wire, sender = self.sock.recvfrom(4096)
        assert sender[0] == self.ip
        first = attr(32, NAS_IDENTIFIER.encode()) + attr(44, session)
        if selectors is not None:
            first += (attr(5, selectors["nas_port"].to_bytes(4, "big"))
                      + attr(87, PORT.encode())
                      + attr(31, selectors["calling_station_id"].encode())
                      + attr(1, selectors["user_name"].encode()))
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

    def reply(self, session, *, code=lab_disconnect.ACK, hold=False, selectors=None):
        wire, sender, proxy = self.request(session, selectors)
        response = lab_disconnect._frame(code, wire[1], proxy, wire[4:20], lab.KEY)
        if code == lab_disconnect.ACK:
            del self.slots[session]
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
        peer.reply(BOUND_PORT, selectors=SELECTORS)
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
            config = root / "disconnect.toml"
            config.write_text((root / "radix.toml").read_text() + f"""
[udp_disconnect]
nas = "{NAS}"
nas_identifier = "{NAS_IDENTIFIER}"
bind = "{endpoint(ip, 0)}"
endpoint = "{endpoint(ip, control.getsockname()[1])}"
""")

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
    for ip in (lab.V4, lab.V6):
        with tempfile.TemporaryDirectory() as directory:
            scenario(args.binary.resolve(), Path(directory), ip)
