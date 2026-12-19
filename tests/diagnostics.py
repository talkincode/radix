"""A03, A06, A08, A10 and A12. Search redacted authorization history locally."""
import argparse
from contextlib import closing, nullcontext
import hashlib
import json
from pathlib import Path
import secrets
import sqlite3
import subprocess
import tempfile
from unittest.mock import patch

import m1
import m1_lab as lab
import m2
import m3
import radsec


def audit(cli, db, address, *, token=m3.VIEWER, limit=100, expected=0):
    # The inspection connection is idle throughout each search. A commit by
    # another connection, including an audit side effect, changes data_version.
    path = db.execute("PRAGMA database_list").fetchone()[2]
    version = db.execute("PRAGMA data_version").fetchone()
    args = [cli, "audit-search", "--database", path, "--address", address, "--limit", str(limit)]
    result = subprocess.run(args, input=token.hex().encode() + b"\n", capture_output=True, timeout=5)
    assert db.execute("PRAGMA data_version").fetchone() == version
    assert result.returncode == expected, (result.returncode, expected)
    for value in (address.encode(), token[:32].hex().encode(), m3.DEVICE.encode(),
                  radsec.NAS_SECRET, m2.SESSION, b"anonymous", b"test-b"):
        assert value not in result.stdout + result.stderr
    if expected:
        assert not result.stdout
        return result.stderr
    assert not result.stderr
    rows = json.loads(result.stdout)
    assert isinstance(rows, list)
    assert all(type(row[k]) is bool for row in rows for k in ("closed", "revoked"))
    return rows


def event(db, grant, nas, family, vlan, version):
    trace, = db.execute("SELECT trace_id FROM grants WHERE id=?", (grant.decode(),)).fetchone()
    # Exact key equality excludes opaque grants, session digests, device IDs,
    # credentials and raw addresses, even for an administrator.
    return dict(trace_id=int(trace), nas_id=nas, family=family, transport="udp",
                vlan=vlan, policy_version=1, closed=False, revoked=False,
                tls_version=version, tls_group="X25519",
                transport_tls_version=None, transport_tls_group=None)


def dual_stack(cli, root):
    driver = cli.parent / "examples/packet_driver" if m1.PIPE else cli
    config = dict(ips=[lab.V4, lab.V6], separate_nas=True, fragment_size=300)
    with lab.server(driver, root, **config) as db, \
            m2.accounting(lab.V4) as a, m2.accounting(lab.V6) as b:
        m3.enroll(root, db)
        first = m1.authenticate(root, db, lab.V4, "TLS1.2")
        second = m1.authenticate(root, db, lab.V6, "TLS1.3", cert="b", expected_vlan=20)
        older = event(db, first, "lab", 4, 10, "TLS1.2")
        newer = event(db, second, "other", 6, 20, "TLS1.3")
        assert audit(cli, db, "::/0") == []
        # Reverse the order of Start events. Order by the acceptance trace,
        # independent of the arrival order of address observations.
        m2.acknowledge(b, m2.request(m2.START, second, addresses=(m2.FIRST, m2.V4_HOST)))
        m2.acknowledge(a, m2.request(m2.START, first, addresses=(m2.FIRST, m2.PREFIX)))
        m2.acknowledge(b, m2.request(m2.INTERIM, second, addresses=("2001:db8:10::3",)))
        m2.acknowledge(a, m2.request(m2.INTERIM, first, addresses=(m2.ROTATED, "192.0.2.11")))
        m2.acknowledge(a, m2.request(m2.INTERIM, second, addresses=("198.51.100.1",)))
        m2.owners(db, ("lab", first), ("other", second))

        for token in (m3.ADMIN, m3.VIEWER):
            for address in (m2.FIRST, "2001:0DB8:0010:0::1/128", m2.PREFIX, "2001:db8:10::/63",
                            "::/0", "192.0.2.10/31", "0.0.0.0/0"):
                assert audit(cli, db, address, token=token) == [newer, older]
            assert audit(cli, db, m2.PREFIX, token=token, limit=1) == [newer]
            assert audit(cli, db, m2.PREFIX, token=token, limit=2) == [newer, older]
        # An unobserved host or subprefix can overlap a reported prefix.
        for address in (m2.ROTATED, "2001:db8:10::ffff", "2001:db8:10:0:8000::/65",
                        "192.0.2.11/32"):
            assert audit(cli, db, address) == [older]
        assert audit(cli, db, m2.V4_HOST) == [newer]
        for address in ("198.51.100.1", "2001:db8:10:1::/64", lab.V4, lab.V6):
            assert audit(cli, db, address) == []

        for token in (m3.DISABLED, secrets.token_bytes(32)):
            denial = audit(cli, db, m2.FIRST, token=token, expected=1)
            assert b"permission denied" in denial
            assert audit(cli, db, "198.51.100.1", token=token, expected=1) == denial
        audit(cli, db, m2.FIRST, token=m3.ADMIN + b"extra", expected=1)
        for address in ("not-an-address", "::ffff:192.0.2.10", "192.0.2.1/24",
                        "192.0.2.0/33", "2001:db8::1/64", "2001:db8::/129"):
            audit(cli, db, address, expected=2)
        for limit in (0, 101):
            audit(cli, db, m2.FIRST, limit=limit, expected=2)

        # Revocation, an observed Stop and actual connectivity are distinct.
        m3.revoke(cli, root / "test.db", expected=2)
        older["revoked"] = True
        assert audit(cli, db, m2.FIRST) == [newer, older]
        m2.owners(db, ("lab", first), ("other", second))
        m2.acknowledge(a, m2.request(m2.STOP, first))
        older["closed"] = True
        m2.addresses(db, first, m2.FIRST, m2.PREFIX, m2.ROTATED, "192.0.2.11", expired=True)
        # A later policy edit must not change a historical grant's VLAN or revision.
        with db:
            db.execute("UPDATE device_policies SET vlan_id=30,policy_version=2 WHERE device_id='b'")
        assert audit(cli, db, m2.FIRST) == [newer, older]
    with lab.server(driver, root, **config) as db:
        assert audit(cli, db, m2.PREFIX) == [newer, older]
        m2.owners(db, ("other", second))
    print("Read-only searches, role checks, prefix overlap, revocation and history passed")


def radsec_history(cli, root):
    driver = cli.parent / "examples/radsec_driver" if m1.PIPE else cli
    ips = [lab.V6]
    server = nullcontext() if m1.PIPE else radsec.service(driver, root, ips, "preferred")
    with server, radsec.connection(driver, root, ips, "preferred", lab.V6) as stream, \
            closing(sqlite3.connect(root / "test.db")) as db, patch.object(lab, "KEY", b"radsec"):
        db.execute("PRAGMA foreign_keys=ON")
        lab.enroll(root, db, name="b", vlan=20)
        with db:
            db.execute("INSERT INTO local_operators VALUES ('reader',?,'viewer',1)",
                       (hashlib.sha256(m3.VIEWER).digest(),))
        nas = radsec.Nas(root, stream, tls12=True)
        nas.run(nas.tls.do_handshake)
        grant = m1.authenticate(root, db, lab.V6, "TLS1.3", cert="b", expected_vlan=20,
                                send_fn=nas.send)
        m2.acknowledge(nas.send, m2.request(m2.START, grant, addresses=(m2.V4_HOST,)))
        expected = event(db, grant, "lab", 6, 20, "TLS1.3")
        expected.update(transport="radsec", transport_tls_version="TLS1.2",
                        transport_tls_group="secp256r1")
        assert audit(cli, db, m2.V4_HOST) == [expected]
        assert audit(cli, db, "::/0") == []
        nas.close()
    print("IPv4 endpoint search with independent IPv6 RadSec and EAP TLS evidence passed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    args = parser.parse_args()
    if not __debug__:
        raise SystemExit("Assertions required")
    print("Test transport:", "handler and TLS pipes (no socket evidence)" if m1.PIPE
          else "UDP and RadSec TCP loopback")
    for run in (dual_stack, radsec_history):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            lab.fixtures(root)
            m1.build_peer(root)
            run(args.binary.resolve(), root)
