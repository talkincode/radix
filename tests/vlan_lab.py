"""A03–A06 and A09–A11. Drive the disposable Linux bridge in isolated-vlans.sh."""
import argparse
from contextlib import closing
import json
import os
from pathlib import Path
import shutil
import socket
import sqlite3
import subprocess
import sys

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
import udp_disconnect as udp
import vlan_probes


ROOT = Path("/run/radix-lab")
A = m2.SESSION
B = m2.SESSION + b"-b"
B_ADDRESSES = ("192.0.2.12", "2001:db8:1::12")


def owners(db, slots):
    enforcement.owners(db, {(udp.NAS, session): grant for session, grant in slots.items()})


def transition(control, command):
    # Only the four fixed link transitions in the parent script are valid.
    print(command, file=control, flush=True)
    if sys.stdin.readline(16) != "ok\n":
        raise RuntimeError("Bridge transition not confirmed")


def membership(a, b):
    # Read the installed kernel state separately from the policy and the peer.
    rows = json.loads(subprocess.check_output(["bridge", "-j", "vlan", "show"], timeout=3))
    ports = {row["ifname"]: row.get("vlans", []) for row in rows}
    for name, expected in (("a0", a), ("b0", b), ("r10", 10), ("r20", 20)):
        entries = ports.get(name, [])
        if expected is None:
            assert not entries, (name, entries)
        else:
            entry, = entries
            assert entry["vlan"] == expected and "vlanEnd" not in entry, (name, entry)
            assert set(entry["flags"]) == {"PVID", "Egress Untagged"}, (name, entry)
    print("Observed virtual access VLANs", dict(A=a, B=b), flush=True)


def admit(root, db, ip, session, cert, vlan, host, control):
    # authenticate checks both the signed Tunnel attributes and the stored VLAN.
    grant = m1.authenticate(root, db, ip, "TLS1.3", cert=cert, expected_vlan=vlan)
    print("Verified Access-Accept", cert, vlan, "over UDP", ip, flush=True)
    transition(control, f"admit-{cert}-{vlan}")
    addresses = (f"192.0.2.{host}", f"2001:db8:1::{host}")
    with m2.accounting(ip) as send:
        m2.acknowledge(send, m2.request(m2.START, grant, session=session, addresses=addresses))
    m2.addresses(db, grant, *addresses)
    return grant


def reuse_after_stop(binary, config, db, peer, slots, replacement):
    # B takes the opaque ID in the NAS inventory, never A's bridge port.
    # Its original session remains open on the same NAS throughout.
    a, b = slots[A], slots[B]
    assert replacement not in (a, b) and peer.slots == {B: b}
    peer.slots[A] = replacement
    with m2.accounting(lab.V4) as send:
        m2.acknowledge(send, m2.request(m2.START, replacement, session=A, addresses=B_ADDRESSES))
    owners(db, peer.slots)
    with m2.accounting(lab.V6) as send:
        for status in (m2.START, m2.INTERIM, m2.STOP):
            m2.acknowledge(send, m2.request(status, a, session=A, addresses=(vlan_probes.ROTATED,)))
            owners(db, peer.slots)
    with udp.attempt(binary, config, A, a) as proc:
        enforcement.result(proc, "ineligible")
    peer.expect_no_datagram()
    for grant in (b, replacement):
        m2.addresses(db, grant, *B_ADDRESSES)
    history = [diagnostics.event(db, grant, "lab", 4, 20, "TLS1.3") for grant in (replacement, b)]
    for address in B_ADDRESSES:
        assert diagnostics.audit(binary, db, address) == history


def check_history(binary, root, db, grant, *, closed):
    addresses = ("192.0.2.11", "2001:db8:1::11", vlan_probes.ROTATED)
    event = diagnostics.event(db, grant, udp.NAS, 6, 10, "TLS1.3")
    event.update(revoked=True, closed=closed)
    redacted = {key: value for key, value in event.items() if key != "nas_id"}
    test = management.Management(binary, root, [lab.V6])
    test.private.extend([grant, *(address.encode() for address in addresses)])
    version = db.execute("PRAGMA data_version").fetchone()
    with operations.session(test) as reader, operations.session(test, m3.ADMIN) as denied:
        for address in addresses:
            for token in (m3.VIEWER, m3.ADMIN):
                assert diagnostics.audit(binary, db, address, token=token) == [event]
            assert reader.search(address) == [redacted]
            denied.search(address, denied=True)
    assert db.execute("PRAGMA data_version").fetchone() == version


def restore_copy(root, expected):
    restored = root / "restored"
    restored.mkdir(mode=0o700)
    target = restored / "test.db"
    for name in ("before-revoke.db", "before-reuse.db"):
        assert not recovery.restore(root / name, target, expected)
        assert not list(restored.iterdir())
    assert recovery.restore(root / "current.db", target, expected)
    for name in ("server.pem", "server.key", "ca.pem"):
        shutil.copy(root / name, restored)
    return restored


def reconcile_stop(binary, restored, db, peer, replacement):
    # The peer retired only B's second session while the service was down.
    # The verified backup still has both bindings until Stop commits.
    original = peer.slots[B]
    saved = {B: original, A: replacement}
    owners(db, saved)
    rows = [diagnostics.event(db, grant, udp.NAS, 4, 20, "TLS1.3")
            for grant in (replacement, original)]
    test = management.Management(binary, restored, [lab.V4])
    test.private.extend([original, replacement, *(addr.encode() for addr in B_ADDRESSES)])

    def history(reader):
        redacted = [{k: v for k, v in row.items() if k != "nas_id"} for row in rows]
        version = db.execute("PRAGMA data_version").fetchone()
        for address in B_ADDRESSES:
            for token in (m3.VIEWER, m3.ADMIN):
                assert diagnostics.audit(binary, db, address, token=token) == rows
            assert reader.search(address) == redacted
        assert db.execute("PRAGMA data_version").fetchone() == version
        return redacted

    with operations.session(test) as reader, m2.accounting(lab.V4) as send:
        with operations.session(test, m3.ADMIN) as denied:
            denied.search(B_ADDRESSES[0], denied=True)
        history(reader)
        stop = m2.request(m2.STOP, replacement, session=A)
        before = recovery.checkpoint(db)
        m2.fail_write(db, send, stop, "UPDATE ON session_addresses")
        assert recovery.checkpoint(db) == before
        history(reader)
        # Finish the pending query only after the identical Stop succeeds.
        pending = reader.search(B_ADDRESSES[1], before_lf=lambda: m2.acknowledge(send, stop))
        rows[0]["closed"] = True
        owners(db, peer.slots)
        assert pending == history(reader)
        for status in (m2.START, m2.INTERIM, m2.STOP):
            packet = m2.request(status, replacement, session=A, addresses=(vlan_probes.ROTATED,))
            m2.acknowledge(send, packet)
            owners(db, peer.slots)
            m2.addresses(db, replacement, *B_ADDRESSES, expired=True)
            m2.addresses(db, original, *B_ADDRESSES)
        history(reader)


def recover_bridge(binary, root, config, peer, slots, expected, committed):
    assert peer.slots[B] == slots[B]
    replacement = peer.slots.pop(A)
    restored = restore_copy(root, expected)
    membership(None, 20)
    vlan_probes.check("restore_pending")
    with lab.server(binary, restored, **config) as db:
        assert recovery.checkpoint(db) == expected
        disconnect = udp.control_config(restored, peer.sock)
        for token, outcome in ((m3.VIEWER, "denied"), (m3.ADMIN, "ineligible")):
            with udp.attempt(binary, disconnect, A, slots[A], token=token) as proc:
                enforcement.result(proc, outcome)
            peer.expect_no_datagram()
        reconcile_stop(binary, restored, db, peer, replacement)
        enforcement.reauthenticate(root, db, lab.V6, udp.NAS, {(udp.NAS, B): slots[B]})
        assert m3.snapshot(db)[:4] == committed[:4]
        check_history(binary, restored, db, slots[A], closed=True)
        peer.expect_no_datagram()
        membership(None, 20)
        vlan_probes.check("restored")
    with closing(sqlite3.connect((root / "test.db").as_uri() + "?mode=ro", uri=True)) as source:
        assert recovery.checkpoint(source) == expected
    print("Verified restore closed only B's reused slot. Original flows survived on both stacks.",
          flush=True)


def recheck(binary, config, peer, slots, stale, delayed, db, committed):
    def attempt(token=m3.ADMIN):
        return udp.attempt(binary, config, A, slots[A], token=token)

    def unchanged():
        peer.expect_no_datagram()
        assert peer.slots == slots and m3.snapshot(db) == committed
        owners(db, peer.slots)
        membership(10, 20)

    with attempt(m3.VIEWER) as proc:
        enforcement.result(proc, "denied")
    unchanged()
    with attempt() as proc:
        peer.observe(proc, A)
        enforcement.send(proc, stale)
        enforcement.result(proc, "unknown")
    unchanged()
    print("Both devices passed traffic while Radix was offline. Stale observation rejected.", flush=True)
    with attempt() as proc:
        enforcement.send(proc, peer.observe(proc, A))
        peer.deliver_late(A, delayed)
        enforcement.result(proc, "unknown")
    unchanged()

    # Even an authenticated ACK may precede inventory and forwarding changes.
    for code, outcome, phase in ((lab_disconnect.NAK, "nak", "nak"),
                                 (lab_disconnect.ACK, "ack", "ack_only")):
        with attempt() as proc:
            enforcement.send(proc, peer.observe(proc, A))
            peer.reply(A, code=code, remove=False)
            enforcement.result(proc, outcome)
        unchanged()
        vlan_probes.check(phase)
    check_history(binary, config.parent, db, slots[A], closed=False)
    print("IPv6 UDP ACK verified. A still owns the session and both devices pass traffic.", flush=True)

    # Remove only the inventory entry. The database still has an open binding.
    assert peer.slots.pop(A) == slots[A]
    with attempt() as proc:
        enforcement.send(proc, peer.observe(proc, A))
        enforcement.result(proc, "ineligible")
    peer.expect_no_datagram()
    assert peer.slots == {B: slots[B]} and m3.snapshot(db) == committed


def exercise(binary, root, control, wire):
    m1.build_peer(root)
    lab.fixtures(root)
    membership(None, None)
    vlan_probes.check("isolated")
    config = dict(ips=[lab.V4, lab.V6], fragment_size=300)
    with lab.server(binary, root, **config, crash=True) as db:
        m3.enroll(root, db)
        slots = {A: admit(root, db, lab.V6, A, "a", 10, 11, control),
                 B: admit(root, db, lab.V4, B, "b", 20, 12, control)}
        peer = udp.Peer(wire, lab.V6, slots)
        disconnect = udp.control_config(root, wire)
        membership(10, 20)
        owners(db, slots)
        assert b"permission denied" in m3.revoke(binary, root / "test.db", m3.VIEWER)[1]
        vlan_probes.check("admitted")

        # Preserve the old TCP stream and use a second IPv6 address for new
        # traffic. A late report of the first address must retain the grant.
        original = "2001:db8:1::11"
        rotated = vlan_probes.ROTATED
        transition(control, "rotate-a")
        with m2.accounting(lab.V6) as send:
            update = m2.request(m2.INTERIM, slots[A], session=A, addresses=(rotated,))
            m2.fail_then_retry(db, send, update, "INSERT ON session_addresses")
            late = m2.request(m2.INTERIM, slots[A], session=A, addresses=(original,))
            m2.acknowledge(send, late)
        owners(db, slots)
        event = diagnostics.event(db, slots[A], "lab", 6, 10, "TLS1.3")
        for address in (original, rotated):
            assert diagnostics.audit(binary, db, address) == [event]
        m2.addresses(db, slots[A], "192.0.2.11", original, rotated)
        vlan_probes.check("rotated")
        print("IPv6 rotation preserved one grant through a failed update and a late report.", flush=True)

        recovery.backup(db, root / "before-revoke.db")
        m3.revoke(binary, root / "test.db", expected=2)
        committed = m3.snapshot(db)
        print("A revocation committed. Verifying the synthetic NAS independently.", flush=True)
        # Keep the signed reply for delivery to a new command after restart.
        with udp.attempt(binary, disconnect, A, slots[A]) as proc:
            stale = peer.observe(proc, A)
            enforcement.send(proc, stale)
            delayed = peer.reply(A, code=lab_disconnect.NAK, hold=True)
            enforcement.result(proc, "unknown")
        peer.expect_no_datagram()
        assert peer.slots == slots and m3.snapshot(db) == committed

    # Only the lab server was killed. Keep the witnesses and sockets alive.
    membership(10, 20)
    vlan_probes.check("offline")
    with lab.server(binary, root, **config, crash=True) as db:
        assert m3.snapshot(db) == committed
        m3.revoke(binary, root / "test.db", expected=0)
        for cert in ("a", "renewed"):
            m1.authenticate(root, db, lab.V6, "TLS1.3", cert=cert, expected="reject_revoked")
        recheck(binary, disconnect, peer, slots, stale, delayed, db, committed)
        print("Synthetic NAS removed A. Accounting still open. Retry suppressed.", flush=True)

        membership(10, 20)
        vlan_probes.check("revoked")
        transition(control, "remove-a-10")
        membership(None, 20)
        replacements = {}
        for ip in (lab.V4, lab.V6):
            m1.authenticate(root, db, ip, "TLS1.3", expected="reject_revoked")
            replacements[ip] = m1.authenticate(root, db, ip, "TLS1.3", cert="b", expected_vlan=20)
        vlan_probes.check("removed")
        owners(db, slots)
        check_history(binary, root, db, slots[A], closed=False)
        stop = m2.request(m2.STOP, slots[A], session=A)
        before_stop = recovery.checkpoint(db)
        with m2.accounting(lab.V6) as send:
            m2.fail_write(db, send, stop, "UPDATE ON accounting_bindings")
        assert recovery.checkpoint(db) == before_stop

    # A is absent from the peer and the bridge even though its Stop rolled
    # back. Keep all client sockets open across this second service loss.
    membership(None, 20)
    vlan_probes.check("stop_failed")
    with lab.server(binary, root, **config) as db:
        assert recovery.checkpoint(db) == before_stop
        owners(db, slots)
        check_history(binary, root, db, slots[A], closed=False)
        with udp.attempt(binary, disconnect, A, slots[A], token=m3.VIEWER) as proc:
            enforcement.result(proc, "denied")
        with udp.attempt(binary, disconnect, A, slots[A]) as proc:
            enforcement.send(proc, peer.observe(proc, A))
            enforcement.result(proc, "ineligible")
        peer.expect_no_datagram()
        assert peer.slots == {B: slots[B]} and recovery.checkpoint(db) == before_stop
        with m2.accounting(lab.V6) as send:
            m2.acknowledge(send, stop)
        owners(db, peer.slots)
        check_history(binary, root, db, slots[A], closed=True)
        print("Stop rollback survived restart. Retry closed only A without another Disconnect.", flush=True)
        recovery.backup(db, root / "before-reuse.db")
        reuse_after_stop(binary, disconnect, db, peer, slots, replacements[lab.V4])
        assert m3.snapshot(db)[:4] == committed[:4]
        membership(None, 20)
        vlan_probes.check("late")
        m2.addresses(db, slots[A], "192.0.2.11", original, rotated, expired=True)
        check_history(binary, root, db, slots[A], closed=True)
        m2.addresses(db, slots[B], *B_ADDRESSES)
        print("Late accounting preserved both B bindings and dual-stack isolation.", flush=True)
        expected = recovery.checkpoint(db)
        recovery.backup(db, root / "current.db")
    recover_bridge(binary, root, config, peer, slots, expected, committed)
    vlan_probes.finish()
    print("finish", file=control, flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("role", choices=("A", "B", "R10", "R20", "NAS"))
    parser.add_argument("binary", type=Path)
    args = parser.parse_args()
    if (not __debug__ or sys.platform != "linux" or os.geteuid() == 0 or m1.PIPE
            or not ROOT.is_dir() or ROOT.stat().st_uid != os.geteuid()):
        raise SystemExit("Run isolated-vlans.sh on a disposable Linux runner")
    if args.role == "NAS":
        assert {name for _, name in socket.if_nameindex()} == {"lo", "br0", "a0", "b0", "r10", "r20"}
        # Keep the parent's command pipe private. Redirect even child process
        # stdout (including the OpenSSL version probe) to the test log.
        with os.fdopen(os.dup(1), "w") as control:
            os.dup2(2, 1)
            try:
                with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as wire:
                    wire.bind((lab.V6, 0))
                    wire.settimeout(4)
                    exercise(args.binary.resolve(), ROOT, control, wire)
            except Exception:
                print("Virtual run incomplete or failed. Hardware results remain unknown.")
                raise
    else:
        vlan_probes.worker(args.role)
