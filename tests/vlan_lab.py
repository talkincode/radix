"""A05, A06, A09, A10 and A11. Drive the disposable Linux bridge in isolated-vlans.sh."""
import argparse
import json
import os
from pathlib import Path
import socket
import subprocess
import sys

import diagnostics
import enforcement
import m1
import m1_lab as lab
import m2
import m3
import vlan_probes


ROOT = Path("/run/radix-lab")
A = enforcement.PRIMARY
B = ("lab", m2.SESSION + b"-b")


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


def admit(root, db, ip, key, cert, vlan, host, control):
    # authenticate checks both the signed Tunnel attributes and the stored VLAN.
    grant = m1.authenticate(root, db, ip, "TLS1.3", cert=cert, expected_vlan=vlan)
    print("Verified Access-Accept", cert, vlan, "over UDP", ip, flush=True)
    transition(control, f"admit-{cert}-{vlan}")
    addresses = (f"192.0.2.{host}", f"2001:db8:1::{host}")
    with m2.accounting(ip) as send:
        m2.acknowledge(send, m2.request(m2.START, grant, session=key[1], addresses=addresses))
    m2.addresses(db, grant, *addresses)
    return grant


def exercise(binary, root, control):
    m1.build_peer(root)
    lab.fixtures(root)
    membership(None, None)
    vlan_probes.check("isolated")
    with lab.server(binary, root, [lab.V4, lab.V6], fragment_size=300) as db:
        m3.enroll(root, db)
        slots = {A: admit(root, db, lab.V6, A, "a", 10, 11, control),
                 B: admit(root, db, lab.V4, B, "b", 20, 12, control)}
        peer = enforcement.Peer(slots)
        membership(10, 20)
        enforcement.owners(db, slots)
        assert b"permission denied" in m3.revoke(binary, root / "test.db", m3.VIEWER)[1]
        vlan_probes.check("admitted")

        # Preserve the old TCP stream and use a second IPv6 address for new
        # traffic. A late report of the first address must retain the grant.
        original = "2001:db8:1::11"
        rotated = vlan_probes.ROTATED
        transition(control, "rotate-a")
        with m2.accounting(lab.V6) as send:
            update = m2.request(m2.INTERIM, slots[A], session=A[1], addresses=(rotated,))
            m2.fail_then_retry(db, send, update, "INSERT ON session_addresses")
            late = m2.request(m2.INTERIM, slots[A], session=A[1], addresses=(original,))
            m2.acknowledge(send, late)
        enforcement.owners(db, slots)
        event = diagnostics.event(db, slots[A], "lab", 6, 10, "TLS1.3")
        for address in (original, rotated):
            assert diagnostics.audit(binary, db, address) == [event]
        m2.addresses(db, slots[A], "192.0.2.11", original, rotated)
        vlan_probes.check("rotated")
        print("IPv6 rotation preserved one grant through a failed update and a late report.", flush=True)

        m3.revoke(binary, root / "test.db", expected=2)
        print("A revocation committed. Verifying the synthetic NAS independently.", flush=True)
        with enforcement.attempt(binary, root, A, slots[A], token=m3.VIEWER) as proc:
            enforcement.result(proc, "denied")
        with enforcement.attempt(binary, root, A, slots[A]) as proc:
            observed = peer.observe(proc, A)
            enforcement.send(proc, observed)
            reply = peer.challenge(proc, observed).exchange(lab.V6, peer.slots)
            enforcement.send(proc, reply)
            enforcement.result(proc, "ack")
        assert peer.slots == {B: slots[B]}
        enforcement.owners(db, slots)
        print("Synthetic Disconnect ACK and peer removal observed. Accounting still open.", flush=True)

        # Intentionally delay the bridge change. Successful endpoint requests
        # in this window disprove any inference of traffic loss from the ACK.
        membership(10, 20)
        vlan_probes.check("revoked")
        transition(control, "remove-a-10")
        membership(None, 20)
        for ip in (lab.V4, lab.V6):
            m1.authenticate(root, db, ip, "TLS1.3", expected="reject_revoked")
            m1.authenticate(root, db, ip, "TLS1.3", cert="b", expected_vlan=20)
        vlan_probes.check("removed")
        enforcement.owners(db, slots)
        enforcement.record(lab.V6, A, m2.STOP, slots[A])
        enforcement.owners(db, peer.slots)
        m2.addresses(db, slots[A], "192.0.2.11", original, rotated, expired=True)
        event.update(closed=True, revoked=True)
        for address in (original, rotated):
            assert diagnostics.audit(binary, db, address) == [event]
        m2.addresses(db, slots[B], "192.0.2.12", "2001:db8:1::12")
        print("Separate Stop closed only A. Full reauthentication denied A and accepted B.", flush=True)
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
                exercise(args.binary.resolve(), ROOT, control)
            except Exception:
                print("Virtual run incomplete or failed. Hardware results remain unknown.")
                raise
    else:
        vlan_probes.worker(args.role)
