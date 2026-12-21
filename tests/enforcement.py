"""A04, A06, A08, A10 and A11. Rehearse revocation with synthetic UDP and RadSec peers."""
import argparse
from contextlib import contextmanager, nullcontext
import hmac
import json
import os
from pathlib import Path
import secrets
import select
import signal
import subprocess
import tempfile

import diagnostics
import lab_disconnect
import lab_radsec
import m1
import m1_lab as lab
import m2
import m3


SHARED = (m2.FIRST, m2.V4_HOST)
PRIMARY = ("lab", m2.SESSION)
LOST = ("lab", m2.SESSION + b"-lost\x00\xff")
BEFORE = ("lab", m2.SESSION + b"-before")
AFTER = ("lab", m2.SESSION + b"-after")
QUEUED = ("lab", m2.SESSION + b"-queued")
AMBIGUOUS = ("lab", m2.SESSION + b"-ambiguous")


def fields(key, grant):
    nas, session = key
    return dict(nas=nas, session=session.hex(), grant=grant.decode("ascii"))


def send(proc, message):
    proc.stdin.write(json.dumps(message).encode() + b"\n")
    proc.stdin.flush()


def receive(proc):
    if not select.select([proc.stdout], [], [], 5)[0]:
        raise TimeoutError("Revocation driver did not respond")
    line = proc.stdout.readline(2048)
    assert line.endswith(b"\n"), "Missing driver response"
    return json.loads(line)


@contextmanager
def attempt(binary, root, key, grant, *, device=m3.DEVICE, token=m3.ADMIN, radsec=False):
    # Keep stdin open until the driver exits. EOF must not substitute for a timeout.
    driver = binary.parent / "examples/revocation_driver"
    env = dict(os.environ, RADIX_TEST_SECRET=lab.KEY.decode())
    args = [driver, "--database", root / "test.db"]
    if radsec:
        args.append("--radsec")
    with subprocess.Popen(args, env=env,
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE) as proc:
        try:
            send(proc, dict(token=token.hex(), device=device, **fields(key, grant)))
            yield proc
            assert proc.poll() is not None, "Missing final result"
            assert not proc.stdout.read() and not proc.stderr.read()
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()


def result(proc, outcome):
    assert receive(proc) == dict(event="result", outcome=outcome, enforcement="unknown"), outcome
    assert proc.wait(timeout=5) == 0


class Peer:
    """Independent inventory, keyed by NAS and opaque session bytes, never IP."""

    def __init__(self, slots):
        self.slots = slots.copy()
        self.ids = set()
        self.channel = None

    def phase(self, proc, event):
        message = receive(proc)
        nonce = message.get("id")
        assert message == dict(event=event, id=nonce), event
        assert len(nonce) == 32 and len(bytes.fromhex(nonce)) == 16 and nonce not in self.ids
        self.ids.add(nonce)
        return nonce

    def observe(self, proc, key):
        nonce = self.phase(proc, "observe")
        return dict(id=nonce, **fields(key, self.slots.get(key, b"")))

    def challenge(self, proc, observation):
        nonce = self.phase(proc, "compare_remove")
        return lab_disconnect.LabDisconnect(observation, nonce, self.channel)


def record(ip, key, status, *grants):
    addresses = SHARED if status == m2.START else ()
    with m2.accounting(ip) as send_packet:
        packet = m2.request(status, *grants, session=key[1], addresses=addresses)
        m2.acknowledge(send_packet, packet)


def session_token(nas, session, nas_key):
    message = b"radix/session/v1\0" + nas.encode() + b"\0" + session
    return hmac.digest(nas_key, message, "sha256")


def owners(db, slots, *, nas_key=None):
    m2.owners(db, *((nas, grant) for (nas, _), grant in slots.items()))
    # RadSec temporarily replaces lab.KEY with the packet authentication value.
    if nas_key is None:
        nas_key = lab.KEY
    # The grant set alone cannot detect two swapped sessions on the same NAS.
    for (nas, session), grant in slots.items():
        token = session_token(nas, session, nas_key).hex()
        assert db.execute("SELECT grant_id FROM online_sessions WHERE nas_id=? AND acct_session_id=?",
                          (nas, token)).fetchall() == [(grant.decode(),)]


def check_log(root, grants):
    logs = (root / "service.log").read_bytes()
    for value in [lab.KEY, m3.DEVICE.encode(), m2.SESSION, m3.ADMIN, m3.VIEWER, m3.DISABLED,
                  *map(str.encode, SHARED), *grants]:
        assert value not in logs and value.hex().encode() not in logs


def duplicate_after_reuse(exchange, ip, slots, replacement, lost_ack):
    """Deliver A's original request again after the synthetic NAS assigns B."""
    assert LOST not in slots and replacement != exchange.grant
    slots[LOST] = replacement
    expected = slots.copy()
    if exchange.channel:
        exchange.channel.interim(LOST, replacement)
    duplicate = exchange.exchange(ip, slots)
    assert duplicate["request"] == lost_ack["request"]
    assert bytes.fromhex(duplicate["response"])[0] == lab_disconnect.NAK
    assert slots == expected


def queued_duplicate(exchange, slots, reassign):
    channel = exchange.channel
    wire = exchange.request()
    assert slots[QUEUED] == exchange.grant
    channel.queue_request(wire, trailing=wire)
    request = channel.nas.reply()
    assert request == wire
    ack = exchange.answer(request, slots)
    assert ack == exchange.response(wire, lab_disconnect.ACK) and QUEUED not in slots
    reassign()
    expected = slots.copy()
    request = channel.nas.reply()
    assert request == wire
    nak = exchange.answer(request, slots)
    assert nak == exchange.response(wire, lab_disconnect.NAK) and slots == expected
    assert channel.to_server(ack + nak) == ack
    assert channel.read_server_frame() == nak
    return dict(id=exchange.nonce.hex(), request=wire.hex(), response=nak.hex())


def exercise(binary, root, ips):
    scenario(binary, root, ips, radsec=False)
    crash_recovery(binary, root / "post-removal", ips[0], radsec=False)
    # Use independent state for each control transport. Never retry one
    # removal over a different connection or address family.
    for ip in ips:
        directory = root / ("radsec6" if ip == lab.V6 else "radsec4")
        directory.mkdir()
        scenario(binary, directory, [ip], radsec=True)
        crash_recovery(binary, directory / "post-removal", ip, radsec=True)


def interrupt_after_removal(proc, peer, ip, survivors):
    observed = peer.observe(proc, PRIMARY)
    send(proc, observed)
    reply = peer.challenge(proc, observed).exchange(ip, peer.slots)
    assert bytes.fromhex(reply["response"])[0] == lab_disconnect.ACK
    assert peer.slots == survivors
    proc.kill()
    assert proc.wait(timeout=5) == -signal.SIGKILL


def reauthenticate(root, db, ip, nas, slots):
    def authenticate(cert, **options):
        return m1.authenticate(root, db, ip, "TLS1.3", cert=cert, **options)

    family = 6 if ip == lab.V6 else 4
    return fresh_decisions(db, family, nas, slots, ("a", "renewed"), authenticate)


def fresh_decisions(db, family, nas, slots, revoked, authenticate):
    """Require a fresh terminal trace for each independent EAP exchange."""
    assert len(set(revoked)) == len(revoked) == 2 and "b" not in revoked
    for cert in (*revoked, "b"):
        before, = db.execute("SELECT max(id) FROM auth_traces").fetchone()
        expected = "accept" if cert == "b" else "reject_revoked"
        grant = authenticate(cert, expected=expected, expected_vlan=20 if cert == "b" else 10)
        # The control peer may use RadSec. These EAP exchanges always use
        # the UDP handler, including when the harness uses pipes.
        rows = db.execute("""SELECT t.nas_id, t.family, t.transport, t.decision, g.id, g.nas_id
                             FROM auth_traces t LEFT JOIN grants g ON g.trace_id = CAST(t.id AS TEXT)
                             WHERE t.id > ? AND t.eap = 1 ORDER BY t.id""",
                          (before,)).fetchall()
        assert len(rows) >= 2, cert
        assert all(row == (nas, family, "udp", "challenge", None, None) for row in rows[:-1]), cert
        binding = (grant.decode(), nas) if cert == "b" else (None, None)
        assert rows[-1] == (nas, family, "udp", expected, *binding), cert
        owners(db, slots)
    print(f"IPv{family} fresh traces denied both A credentials and matched B's VLAN 20 grant.")
    return grant


def crash_recovery(binary, root, ip, *, radsec):
    """Crash after the peer removes A, before the driver receives its ACK."""
    root.mkdir()
    m1.build_peer(root)
    lab.fixtures(root)
    driver = binary.parent / "examples/packet_driver" if m1.PIPE else binary
    sibling = ("lab", m2.SESSION + b"-survivor")
    family = 6 if ip == lab.V6 else 4

    def history(db, *rows):
        for token in (m3.VIEWER, m3.ADMIN):
            for address in SHARED:
                assert diagnostics.audit(binary, db, address, token=token) == list(rows)

    with lab.server(driver, root, [ip], fragment_size=300, crash=True) as db:
        m3.enroll(root, db)
        a = m1.authenticate(root, db, ip, "TLS1.3")
        b = m1.authenticate(root, db, ip, "TLS1.3", cert="b", expected_vlan=20)
        record(ip, PRIMARY, m2.START, a)
        record(ip, sibling, m2.START, b)
        original = {PRIMARY: a, sibling: b}
        peer = Peer(original)
        owners(db, original)
        # B already has a fresh grant, but its Start will arrive after restart.
        fresh = m1.authenticate(root, db, ip, "TLS1.3", cert="b", expected_vlan=20)
        old = diagnostics.event(db, a, "lab", family, 10, "TLS1.3")
        survivor = diagnostics.event(db, b, "lab", family, 20, "TLS1.3")
        new = diagnostics.event(db, fresh, "lab", family, 20, "TLS1.3")
        m3.revoke(binary, root / "test.db", expected=2)
        old["revoked"] = True
        history(db, survivor, old)
        pending = m3.snapshot(db)
        stream = lab_radsec.paired(root, ip) if radsec else nullcontext()
        with stream as channel, attempt(binary, root, PRIMARY, a, radsec=radsec) as proc:
            peer.channel = channel
            if channel:
                channel.interim(PRIMARY, a)
            interrupt_after_removal(proc, peer, ip, {sibling: b})

    check_log(root, [a, b, fresh])
    peer.channel = None
    peer.slots[PRIMARY] = fresh
    with lab.server(driver, root, [ip], fragment_size=300) as db:
        assert m3.snapshot(db) == pending
        owners(db, original)
        history(db, survivor, old)
        diagnostics.audit(binary, db, SHARED[0], token=m3.DISABLED, expected=1)
        with attempt(binary, root, PRIMARY, a, token=m3.VIEWER, radsec=radsec) as proc:
            result(proc, "denied")
        with attempt(binary, root, PRIMARY, a, radsec=radsec) as proc:
            send(proc, peer.observe(proc, PRIMARY))
            result(proc, "ineligible")
        assert m3.snapshot(db) == pending

        # No Stop for A has arrived. Only B's Start supersedes the old binding.
        record(ip, PRIMARY, m2.START, fresh)
        owners(db, peer.slots)
        old["closed"] = True
        history(db, new, survivor, old)
        for status in (m2.STOP, m2.START):
            record(ip, PRIMARY, status, a)
            owners(db, peer.slots)
        with m2.accounting(ip) as transmit:
            late = m2.request(m2.INTERIM, a, session=PRIMARY[1], addresses=(m2.ROTATED,))
            m2.acknowledge(transmit, late)
        assert diagnostics.audit(binary, db, m2.ROTATED) == []
        history(db, new, survivor, old)
        with attempt(binary, root, PRIMARY, a, radsec=radsec) as proc:
            result(proc, "ineligible")
        assert peer.slots == {PRIMARY: fresh, sibling: b}
        m2.addresses(db, a, *SHARED, expired=True)
        for grant in (b, fresh):
            m2.addresses(db, grant, *SHARED)
        accepted = reauthenticate(root, db, ip, "lab", peer.slots)
        assert m3.snapshot(db)[:4] == pending[:4]
    check_log(root, [a, b, fresh, accepted])
    print("Post-removal crash preserved B and separated revocation from closure")


def scenario(binary, root, ips, *, radsec):
    m1.build_peer(root)
    lab.fixtures(root)
    driver = binary.parent / "examples/packet_driver" if m1.PIPE else binary
    config = dict(ips=ips, separate_nas=len(ips) == 2, fragment_size=300)
    sibling = ("other", m2.SESSION) if len(ips) == 2 else ("lab", m2.SESSION + b"-b")
    reassigned = [BEFORE, AFTER, LOST]
    if radsec:
        reassigned.append(QUEUED)
    slots = {}
    with lab.server(driver, root, **config, crash=True) as db:
        m3.enroll(root, db)
        for key in (PRIMARY, *reassigned, AMBIGUOUS):
            cert = "renewed" if key == LOST else "a"
            slots[key] = m1.authenticate(root, db, ips[0], "TLS1.3", cert=cert)
            record(ips[0], key, m2.START, slots[key])
        slots[sibling] = m1.authenticate(root, db, ips[-1], "TLS1.3", cert="b", expected_vlan=20)
        record(ips[-1], sibling, m2.START, slots[sibling])
        # New grants for B are accepted but their Starts have not arrived yet.
        replacements = {key: m1.authenticate(root, db, ips[0], "TLS1.3", cert="b",
                                              expected_vlan=20) for key in reassigned}
        owners(db, slots)
        for grant in slots.values():
            m2.addresses(db, grant, *SHARED)
        peer = Peer(slots)

        def start(key=PRIMARY, **opts):
            return attempt(binary, root, key, slots[key], radsec=radsec, **opts)

        with start() as proc:
            result(proc, "ineligible")
        m3.revoke(binary, root / "test.db", expected=2)
        committed = m3.snapshot(db)
        with start() as proc:
            stale = peer.observe(proc, PRIMARY)
            proc.kill()
            assert proc.wait(timeout=5) == -signal.SIGKILL

    grants = [*slots.values(), *replacements.values()]
    check_log(root, grants)
    stream = lab_radsec.paired(root, ips[0]) if radsec else nullcontext()
    with lab.server(driver, root, **config) as db, stream as channel:
        peer.channel = channel
        if channel:
            channel.interim(PRIMARY, slots[PRIMARY])
        assert m3.snapshot(db) == committed
        for token in (m3.VIEWER, m3.DISABLED, secrets.token_bytes(32)):
            with start(token=token) as proc:
                result(proc, "denied")
        with start(device="b") as proc:
            result(proc, "ineligible")
        with start(sibling, device="b") as proc:
            result(proc, "ineligible")
        for wrong in (sibling, LOST):
            with attempt(binary, root, wrong, slots[PRIMARY], radsec=radsec) as proc:
                result(proc, "ineligible")
        # A reply with just one mismatched field must fail, even with a fresh ID.
        for field, value in (("nas", "other"), ("session", LOST[1].hex()),
                             ("grant", slots[sibling].decode())):
            with start() as proc:
                observed = peer.observe(proc, PRIMARY)
                observed[field] = value
                send(proc, observed)
                result(proc, "ineligible")

        # The operator is demoted while an accurate observation is in flight.
        with start() as proc:
            observed = peer.observe(proc, PRIMARY)
            with db:
                db.execute("UPDATE local_operators SET role='viewer' WHERE id='owner'")
            send(proc, observed)
            result(proc, "denied")
        with db:
            db.execute("UPDATE local_operators SET role='admin' WHERE id='owner'")

        with start() as proc:
            peer.phase(proc, "observe")
            send(proc, stale)
            result(proc, "unknown")
        with start() as proc:
            peer.phase(proc, "observe")
            proc.stdin.write(b'{"id":')
            proc.stdin.flush()
            result(proc, "unknown")
        previous = None
        for fault in lab_disconnect.INVALID:
            with start() as proc:
                observed = peer.observe(proc, PRIMARY)
                send(proc, observed)
                exchange = peer.challenge(proc, observed)
                previous = exchange.invalid(fault, peer.slots, previous)
                send(proc, previous)
                result(proc, "unknown")
            assert peer.slots == slots, fault
        assert peer.slots == slots and m3.snapshot(db) == committed
        print("Restart, exact claim, operator recheck, stale replies and timeout passed")
        print("Rejected synthetic Disconnect evidence:", ", ".join(lab_disconnect.INVALID))

        # Removal can succeed while its reply is lost. A retry must observe
        # the now empty slot, even though accounting still shows an owner.
        with start(LOST) as proc:
            observed = peer.observe(proc, LOST)
            send(proc, observed)
            lost = peer.challenge(proc, observed)
            lost_ack = lost.exchange(ips[0], peer.slots)
            assert bytes.fromhex(lost_ack["response"])[0] == lab_disconnect.ACK
            assert LOST not in peer.slots
            result(proc, "unknown")
        with start(LOST) as proc:
            send(proc, peer.observe(proc, LOST))
            result(proc, "ineligible")
        # The NAS has already reused the slot but B's Start has not arrived.
        # A fresh driver must stop at observation despite stale local ownership.
        duplicate_after_reuse(lost, ips[0], peer.slots, replacements[LOST], lost_ack)
        with start(LOST) as proc:
            send(proc, peer.observe(proc, LOST))
            result(proc, "ineligible")
        # A delayed valid ACK cannot satisfy another pending comparison,
        # even when delivered in that comparison's current driver envelope.
        with start() as proc:
            observed = peer.observe(proc, PRIMARY)
            send(proc, observed)
            nonce = peer.phase(proc, "compare_remove")
            send(proc, dict(lost_ack, id=nonce))
            result(proc, "unknown")
        expected = {**slots, LOST: replacements[LOST]}
        assert peer.slots == expected
        assert m3.snapshot(db) == committed
        with start() as proc:
            observed = peer.observe(proc, PRIMARY)
            send(proc, observed)
            reply = peer.challenge(proc, observed).exchange(ips[0], peer.slots)
            assert PRIMARY not in peer.slots
            send(proc, reply)
            result(proc, "ack")
        del expected[PRIMARY]
        assert peer.slots == expected
        assert m3.snapshot(db) == committed
        for key in (PRIMARY, LOST):
            record(ips[0], key, m2.STOP, slots[key])
            with start(key) as proc:
                result(proc, "ineligible")
            m2.addresses(db, slots[key], *SHARED, expired=True)
        record(ips[0], LOST, m2.START, replacements[LOST])
        owners(db, peer.slots)
        print("Synthetic removal, lost ACK, fresh inventory check and separate Stop passed")

        def replace(key):
            peer.slots[key] = replacements[key]
            record(ips[0], key, m2.START, replacements[key])

        # A recheck catches a new owner when an old observation arrives late.
        with start(BEFORE) as proc:
            observed = peer.observe(proc, BEFORE)
            replace(BEFORE)
            send(proc, observed)
            result(proc, "ineligible")
        # After the last local read, only the NAS can guard the final comparison.
        with start(AFTER) as proc:
            observed = peer.observe(proc, AFTER)
            send(proc, observed)
            exchange = peer.challenge(proc, observed)
            reply = exchange.exchange(ips[-1], peer.slots, before_compare=lambda: replace(AFTER))
            assert peer.slots[AFTER] == replacements[AFTER]
            send(proc, reply)
            result(proc, "nak")
        if channel:
            with start(QUEUED) as proc:
                observed = peer.observe(proc, QUEUED)
                send(proc, observed)
                exchange = peer.challenge(proc, observed)
                send(proc, queued_duplicate(exchange, peer.slots, lambda: replace(QUEUED)))
                result(proc, "nak")
            owners(db, peer.slots)
            assert m3.snapshot(db)[:4] == committed[:4]
            print("Queued TLS duplicate and coalesced replies preserved B")
        for key, grant in replacements.items():
            assert peer.slots[key] == grant
            for status in (m2.STOP, m2.START):
                record(ips[0], key, status, slots[key])
                owners(db, peer.slots)
            with start(key) as proc:
                result(proc, "ineligible")
            m2.addresses(db, grant, *SHARED)
        print("Duplicate Disconnect and delayed ACK preserved B after session reuse")
        # Multiple Class values leave the binding untouched but make the
        # sequence of Starts ambiguous. No removal is safe on this evidence.
        record(ips[0], AMBIGUOUS, m2.START, slots[AMBIGUOUS], slots[sibling])
        with start(AMBIGUOUS) as proc:
            result(proc, "ineligible")
        for ip in ips:
            nas = "other" if len(ips) == 2 and ip == lab.V6 else "lab"
            grants.append(reauthenticate(root, db, ip, nas, peer.slots))
        assert peer.slots[sibling] == slots[sibling]
        if channel:
            channel.interim(sibling, slots[sibling])
        owners(db, peer.slots)
        m2.addresses(db, slots[sibling], *SHARED)
        assert m3.snapshot(db)[:4] == committed[:4]
    check_log(root, grants)
    print("Reassignment, delayed events, ambiguous Start, A denial and B reauthentication passed")
    if radsec:
        medium = "memory BIOs" if m1.PIPE else "loopback TCP"
        print("Synthetic Disconnect: reused RadSec over", medium, ips[0])
    else:
        print("Synthetic Disconnect:", "in-memory frames" if m1.PIPE else "paired loopback UDP")
    print("Hardware removal and endpoint traffic remain unknown.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--family", type=int, choices=(4, 6))
    args = parser.parse_args()
    if not __debug__:
        raise SystemExit("Assertions required")
    ips = {None: [lab.V4, lab.V6], 4: [lab.V4], 6: [lab.V6]}[args.family]
    print("EAP and accounting:", "handler pipes (no UDP evidence)" if m1.PIPE else "UDP loopback")
    with tempfile.TemporaryDirectory() as directory:
        exercise(args.binary.resolve(), Path(directory), ips)
