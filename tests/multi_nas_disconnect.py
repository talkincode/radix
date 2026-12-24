"""Multi-NAS Disconnect routing over UDP and RadSec on IPv4, IPv6 and dual-stack.

One hub registers two branch NAS devices plus one registered NAS without a
control target. Operator requests in one `[[udp_disconnect]]` /
`[[radsec_disconnect]]` array must reach only the NAS named by `nas`, even
when both branches report identical session bytes. Requests for a registered
but unconfigured NAS, an unknown NAS, or a session owned by another NAS must
not reach any NAS.
"""
import argparse
from contextlib import ExitStack, closing, contextmanager
import hashlib
import json
import os
from pathlib import Path
import socket
import sqlite3
import ssl
import stat
import subprocess
import sys
import tempfile
import time
from unittest.mock import patch

import diagnostics
import enforcement
import lab_disconnect
import m1
import m1_lab as lab
import m2
import m3
import radsec
import radsec_disconnect as rd
import udp_disconnect as udp
from m0 import ZERO, attr


LAB, OTHER, SPARE = "lab", "other", "spare"
BRANCHES = (LAB, OTHER)
IDENTIFIERS = {LAB: "BranchLab", OTHER: "BranchOther", SPARE: "BranchSpare"}
# Each NAS owns distinct source addresses, so one hub can register several NAS
# devices per family. The extra loopback aliases exist only inside the namespace.
SOURCES = {
    LAB: {4: "127.0.0.1", 6: "::1"},
    OTHER: {4: "127.0.0.2", 6: "::2"},
    SPARE: {4: "127.0.0.3", 6: "::3"},
}
SESSION_A = b"multi-nas-session-a"
SESSION_B = b"multi-nas-session-b"
AUTH_PORT = 18540
RADSEC_PORT = 18660
NETNS_FLAG = "RADIX_MULTI_NAS_NETNS"
# RadSec tests replace lab.KEY with the packet authentication value.
NAS_SECRET = lab.KEY
STACKS = {"ipv4-only": [4], "ipv6-only": [6], "dual-stack": [4, 6]}


def endpoint(ip, port):
    return f"[{ip}]:{port}" if ":" in ip else f"{ip}:{port}"


def host(ip):
    return f"[{ip}]" if ":" in ip else ip


class Peer(udp.Peer):
    """A synthetic UDP NAS that checks its own NAS-Identifier."""

    def __init__(self, sock, ip, slots, *, nas):
        super().__init__(sock, ip, slots, nas=nas)
        self.identifier = IDENTIFIERS[nas]

    def observe(self, proc, session):
        message = enforcement.receive(proc)
        nonce = message.get("id")
        assert message == dict(event="observe", id=nonce)
        assert len(nonce) == 32 and len(bytes.fromhex(nonce)) == 16 and nonce not in self.ids
        self.ids.add(nonce)
        return dict(id=nonce, nas=self.nas, nas_identifier=self.identifier,
                    session=session.hex(), grant=self.slots.get(session, b"").decode(),
                    port=udp.PORT)

    def request(self, session, selectors=None):
        wire, sender = self.sock.recvfrom(4096)
        assert sender[0] == self.ip
        first = attr(32, self.identifier.encode()) + attr(44, session)
        if selectors is not None:
            first += udp.selector_attributes(selectors)
        rest = wire[20:]
        assert rest.startswith(first), "Disconnect carried another NAS-Identifier"
        proxy = rest[len(first):]
        assert proxy[:2] == b"\x21\x12"
        nonce = proxy[2:18]
        assert len(nonce) == 16 and nonce not in self.nonces
        self.nonces.add(nonce)
        attrs = first + attr(33, nonce)
        assert wire == lab_disconnect._frame(40, wire[1], attrs, ZERO, lab.KEY)
        assert session in self.slots
        return wire, sender, attr(33, nonce)


def registrations(nas_sources, pins=None, udp=True):
    text = ""
    for nas, sources in nas_sources.items():
        pin = f'radsec_fingerprint = "{pins[nas]}"\n' if pins else ""
        text += f"""[[nas]]
id = "{nas}"
enabled = true
endpoints = {json.dumps(sources if udp else [])}
secret_env = "RADIX_TEST_SECRET"
{pin}"""
    return text


@contextmanager
def hub(binary, root, config_text):
    config = root / "radix.toml"
    config.write_text(config_text)
    log = root / "service.log"
    env = dict(os.environ, RADIX_TEST_SECRET=NAS_SECRET.decode())
    with log.open("wb") as out:
        proc = subprocess.Popen([binary, "--config", config], env=env, stderr=out)
    try:
        deadline = time.monotonic() + 8
        while b'"ready"' not in log.read_bytes():
            if proc.poll() is not None or time.monotonic() > deadline:
                raise RuntimeError(f"hub failed to start: {log.read_text()}")
            time.sleep(0.02)
        with closing(sqlite3.connect(root / "test.db")) as db:
            db.execute("PRAGMA foreign_keys=ON")
            yield config, db
        proc.terminate()
        assert proc.wait(timeout=5) == 0
        logs = log.read_bytes()
        assert b'"stopped"' in logs and NAS_SECRET not in logs
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()


EAP = """[eap_tls]
ca_file = "ca.pem"
cert_file = "server.pem"
key_file = "server.key"
fragment_size = 300
"""


def udp_hub_config(families, nas_sources, disconnect):
    hosts = [host(SOURCES[LAB][family]) for family in families]
    return f"""database = "test.db"
auth_bind = {json.dumps([f"{h}:{AUTH_PORT}" for h in hosts])}
acct_bind = {json.dumps([f"{h}:{AUTH_PORT + 1}" for h in hosts])}
{registrations(nas_sources)}{EAP}{disconnect}"""


def udp_targets(peers):
    text = ""
    for nas, peer in peers.items():
        ip, port = peer.sock.getsockname()[:2]
        text += f"""[[udp_disconnect]]
nas = "{nas}"
nas_identifier = "{IDENTIFIERS[nas]}"
bind = "{endpoint(ip, 0)}"
endpoint = "{endpoint(ip, port)}"
"""
    return text


def authenticate(root, db, destination, source, cert, vlan):
    with m1.transport(destination, source=source) as send:
        return m1.authenticate(root, db, destination, "TLS1.3", cert=cert,
                               expected_vlan=vlan, send_fn=send)


def account(destination, source, session, grant):
    with m2.accounting(destination, source=source) as send:
        packet = m2.request(m2.START, grant, session=session, addresses=enforcement.SHARED)
        m2.acknowledge(send, packet)


def check_owners(db, owners):
    enforcement.owners(db, owners, nas_key=NAS_SECRET)


def audit_nas(binary, db, address, nas):
    path = db.execute("PRAGMA database_list").fetchone()[2]
    args = [binary, "audit-search", "--database", path, "--address", address, "--limit", "100"]
    if nas is not None:
        args += ["--nas", nas]
    result = subprocess.run(args, input=m3.VIEWER.hex().encode() + b"\n",
                            capture_output=True, timeout=5)
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


def scoped_audit(binary, db, addresses):
    """Every shared address lists both branches; --nas keeps exactly one branch."""
    for address in addresses:
        everything = audit_nas(binary, db, address, None)
        scoped = {nas: audit_nas(binary, db, address, nas) for nas in BRANCHES}
        for nas, rows in scoped.items():
            assert rows and all(row["nas_id"] == nas for row in rows), (address, nas, rows)
        assert sorted(row["trace_id"] for rows in scoped.values() for row in rows) == \
            sorted(row["trace_id"] for row in everything), address
        assert audit_nas(binary, db, address, SPARE) == []


def rejected_configs(binary, root, config, base_text, blocks, env_secret):
    """Invalid multi-NAS arrays fail before any Disconnect is attempted."""
    env = dict(os.environ, RADIX_TEST_SECRET=env_secret)
    for block in blocks:
        config.write_text(base_text + block)
        result = subprocess.run([binary, "disconnect-session", "--config", config],
                                input=b"", env=env, capture_output=True, timeout=5)
        assert result.returncode != 0 and not result.stdout, block
        assert b"Disconnect configuration failed" in result.stderr, (block, result.stderr)
    config.write_text(base_text)


def udp_scenario(binary, root, stack):
    families = STACKS[stack]
    m1.build_peer(root)
    lab.fixtures(root)
    # Control peers listen on the family each branch uses for Disconnect.
    # Dual-stack mixes one IPv4 and one IPv6 branch control endpoint.
    control_family = {LAB: families[0], OTHER: families[-1]}
    peers, grants = {}, {}
    nas_sources = {nas: [SOURCES[nas][f] for f in families] for nas in (LAB, OTHER, SPARE)}
    with ExitStack() as stack_exit:
        for nas in BRANCHES:
            family = control_family[nas]
            af = socket.AF_INET6 if family == 6 else socket.AF_INET
            sock = stack_exit.enter_context(socket.socket(af, socket.SOCK_DGRAM))
            sock.bind((SOURCES[nas][family], 0))
            sock.settimeout(4)
            peers[nas] = Peer(sock, SOURCES[nas][family], {}, nas=nas)
        disconnect = udp_targets(peers)
        base = udp_hub_config(families, nas_sources, "")
        with patch.object(lab, "PORT", AUTH_PORT), hub(binary, root, base + disconnect) as (config, db):
            m3.enroll(root, db)
            slots = {nas: {} for nas in BRANCHES}
            for family in families:
                destination = SOURCES[LAB][family]
                for nas in BRANCHES:
                    source = SOURCES[nas][family]
                    for session, cert, vlan in ((SESSION_A, "a", 10), (SESSION_B, "b", 20)):
                        grant = authenticate(root, db, destination, source, cert, vlan)
                        grants[nas, family, session] = grant
                        account(destination, source, session, grant)
            # The latest Start on either family owns the NAS session.
            current = families[-1]
            for nas in BRANCHES:
                for session in (SESSION_A, SESSION_B):
                    slots[nas][session] = grants[nas, current, session]
                peers[nas].slots = slots[nas].copy()
            owners = {(nas, session): slots[nas][session]
                      for nas in BRANCHES for session in (SESSION_A, SESSION_B)}
            check_owners(db, owners)
            audit_addresses = [m2.FIRST, m2.V4_HOST]
            before_revoke = m3.snapshot(db)

            def start(nas, session=SESSION_A, **options):
                grant = options.pop("grant", None) or slots[nas][session]
                return udp.attempt(binary, config, session, grant, nas=nas, **options)

            def quiet():
                for peer in peers.values():
                    peer.expect_no_datagram()

            # Not revoked yet: both branches refuse without contacting a NAS.
            for nas in BRANCHES:
                with start(nas) as proc:
                    enforcement.result(proc, "ineligible")
            quiet()
            m3.revoke(binary, root / "test.db", expected=2)
            committed = m3.snapshot(db)
            assert committed != before_revoke

            # Roles: viewer and disabled admin cannot dispatch to either branch.
            for token in (m3.VIEWER, m3.DISABLED):
                for nas in BRANCHES:
                    with start(nas, token=token) as proc:
                        enforcement.result(proc, "denied")
            quiet()

            # Unconfigured but registered NAS, unknown NAS, and the sibling device.
            for nas in (SPARE, "missing"):
                with udp.attempt(binary, config, SESSION_A, slots[LAB][SESSION_A],
                                 nas=nas) as proc:
                    enforcement.result(proc, "ineligible")
            for nas in BRANCHES:
                with start(nas, SESSION_B) as proc:
                    enforcement.result(proc, "ineligible")
            quiet()

            # A session that belongs to the other branch cannot be disconnected
            # by naming this branch, even with identical session bytes.
            for nas, other in ((LAB, OTHER), (OTHER, LAB)):
                foreign = slots[other][SESSION_A]
                with start(nas, grant=foreign) as proc:
                    enforcement.result(proc, "ineligible")
                with start(nas) as proc:
                    observation = peers[nas].observe(proc, SESSION_A)
                    enforcement.send(proc, {**observation, "nas": other})
                    enforcement.result(proc, "ineligible")
                with start(nas) as proc:
                    observation = peers[nas].observe(proc, SESSION_A)
                    enforcement.send(proc, {**observation, "nas_identifier": IDENTIFIERS[other]})
                    enforcement.result(proc, "ineligible")
            quiet()

            # Simultaneous requests route to both branches at once. Hold the
            # first reply so both requests are in flight together.
            with start(LAB) as first, start(OTHER) as second:
                enforcement.send(first, peers[LAB].observe(first, SESSION_A))
                enforcement.send(second, peers[OTHER].observe(second, SESSION_A))
                held, held_to = peers[LAB].prepare_reply(SESSION_A, lab_disconnect.ACK,
                                                         remove=False)
                peers[OTHER].reply(SESSION_A)
                enforcement.result(second, "ack")
                peers[LAB].sock.sendto(held, held_to)
                enforcement.result(first, "ack")
            quiet()
            # An unreachable configured target reports unknown and never falls
            # back to the other branch.
            dead_family = control_family[OTHER]
            with socket.socket(socket.AF_INET6 if dead_family == 6 else socket.AF_INET,
                               socket.SOCK_DGRAM) as probe:
                probe.bind((SOURCES[OTHER][dead_family], 0))
                dead_port = probe.getsockname()[1]
            closed = udp_targets({LAB: peers[LAB]}) + f"""[[udp_disconnect]]
nas = "{OTHER}"
nas_identifier = "{IDENTIFIERS[OTHER]}"
bind = "{endpoint(SOURCES[OTHER][dead_family], 0)}"
endpoint = "{endpoint(SOURCES[OTHER][dead_family], dead_port)}"
"""
            config.write_text(base + closed)
            with start(OTHER) as proc:
                # The observation is local to the CLI; no NAS receives it.
                message = enforcement.receive(proc)
                assert message["event"] == "observe"
                enforcement.send(proc, dict(id=message["id"], nas=OTHER,
                                            nas_identifier=IDENTIFIERS[OTHER],
                                            session=SESSION_A.hex(),
                                            grant=slots[OTHER][SESSION_A].decode(),
                                            port=udp.PORT))
                enforcement.result(proc, "unknown")
            quiet()
            config.write_text(base + disconnect)

            duplicate = disconnect + f"""[[udp_disconnect]]
nas = "{LAB}"
nas_identifier = "{IDENTIFIERS[LAB]}"
bind = "{endpoint(SOURCES[LAB][control_family[LAB]], 0)}"
endpoint = "{endpoint(SOURCES[LAB][control_family[LAB]], 3799)}"
"""
            crossed = udp_targets({LAB: peers[LAB]}) + f"""[[udp_disconnect]]
nas = "{OTHER}"
nas_identifier = "{IDENTIFIERS[OTHER]}"
bind = "{endpoint(SOURCES[LAB][control_family[LAB]], 0)}"
endpoint = "{endpoint(SOURCES[LAB][control_family[LAB]], 3799)}"
"""
            rejected_configs(binary, root, config, base, [duplicate, crossed], lab.KEY.decode())
            config.write_text(base + disconnect)
            assert m3.snapshot(db) == committed
    print(f"UDP multi-NAS Disconnect on {stack}: routed both branches, "
          "refused unconfigured, foreign and cross-branch requests")



# RadSec transport certificate presented by each NAS device.
RADSEC_CERTS = {LAB: "mismatch", OTHER: "b", SPARE: "a"}
RADSEC_SOCKETS = {LAB: "lab-control.sock", OTHER: "other-control.sock"}


def fingerprint(root, name):
    der = ssl.PEM_cert_to_DER_cert((root / f"{name}.pem").read_text())
    return hashlib.sha256(der).hexdigest()


@contextmanager
def radsec_operator(binary, config, nas, session, grant, *, token=m3.ADMIN, selectors=udp.SELECTORS):
    env = dict(os.environ, RADIX_TEST_SECRET=NAS_SECRET.decode("ascii"))
    args = [binary, "disconnect-session", "--config", config, "--transport", "radsec"]
    with subprocess.Popen(args, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE) as proc:
        try:
            intent = dict(token=token.hex(), device=m3.DEVICE, nas=nas, session=session.hex(),
                          grant=grant.decode("ascii"), port=udp.PORT)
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


class RadSecInventory:
    def __init__(self, nas):
        self.nas = nas
        self.grants = {}
        self.nonces = set()

    def observe(self, proc, session):
        event = enforcement.receive(proc)
        nonce = event.get("id")
        assert event == dict(event="observe", id=nonce), event
        assert len(bytes.fromhex(nonce)) == 16 and nonce not in self.nonces
        self.nonces.add(nonce)
        return dict(id=nonce, nas=self.nas, nas_identifier=IDENTIFIERS[self.nas],
                    session=session.hex(), grant=self.grants[session].decode("ascii"),
                    port=udp.PORT, selectors=udp.SELECTORS)


def radsec_request(nas_stream, inventory, session, observation):
    nonce = bytes.fromhex(observation["id"])
    attrs = (attr(32, IDENTIFIERS[inventory.nas].encode("ascii")) + attr(44, session)
             + attr(5, udp.SELECTORS["nas_port"].to_bytes(4, "big"))
             + attr(87, udp.PORT.encode("ascii"))
             + attr(31, udp.SELECTORS["calling_station_id"].encode("ascii"))
             + attr(1, udp.SELECTORS["user_name"].encode("ascii")))
    proxy = attr(33, nonce)
    wire = nas_stream.reply()
    assert wire == lab_disconnect._frame(40, nonce[0], attrs + proxy, ZERO, rd.WIRE_KEY)
    assert inventory.grants[session] == observation["grant"].encode("ascii")
    return wire, proxy


def radsec_answer(nas_stream, request, code):
    wire, proxy = request
    response = lab_disconnect._frame(code, wire[1], proxy, wire[4:20], rd.WIRE_KEY)
    rd.write(nas_stream, response[:2])
    rd.write(nas_stream, response[2:])


def connect_nas(root, ip, cert):
    sock = socket.create_connection((ip, RADSEC_PORT), timeout=5)
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    groups = m1.CLASSICAL if hasattr(ssl.SSLContext, "set_groups") else m1.BOTH
    nas = radsec.Nas(root, (sock.sendall, lambda: sock.recv(65536)), cert=cert, groups=groups)
    nas.run(nas.tls.do_handshake)
    assert nas.tls.version() == "TLSv1.3"
    return sock, nas


def radsec_targets(sockets):
    return "".join(f"""[[radsec_disconnect]]
nas = "{nas}"
nas_identifier = "{IDENTIFIERS[nas]}"
socket = "{name}"
require_accounting_selectors = true
""" for nas, name in sockets.items())


def radsec_scenario(binary, root, stack):
    families = STACKS[stack]
    m1.build_peer(root)
    lab.fixtures(root)
    # Dual-stack connects one branch over IPv4 and the other over IPv6.
    stream_family = {LAB: families[0], OTHER: families[-1]}
    pins = {nas: fingerprint(root, cert) for nas, cert in RADSEC_CERTS.items()}
    pins["_udp"] = False
    hosts = [host(SOURCES[LAB][family]) for family in families]
    base = f"""database = "test.db"
auth_bind = []
acct_bind = []
{registrations({nas: [] for nas in (LAB, OTHER, SPARE)}, pins, udp=False)}[radsec]
bind = {json.dumps([f"{h}:{RADSEC_PORT}" for h in hosts])}
ca_file = "ca.pem"
cert_file = "server.pem"
key_file = "server.key"
{EAP}"""
    disconnect = radsec_targets(RADSEC_SOCKETS)
    streams, raw = {}, {}
    with patch.object(lab, "KEY", rd.WIRE_KEY), \
            hub(binary, root, base + disconnect) as (config, db):
        try:
            for nas, name in RADSEC_SOCKETS.items():
                mode = (root / name).stat().st_mode
                assert stat.S_ISSOCK(mode) and stat.S_IMODE(mode) == 0o600
            m3.enroll(root, db)
            inventories = {nas: RadSecInventory(nas) for nas in BRANCHES}
            for nas in BRANCHES:
                raw[nas], streams[nas] = connect_nas(
                    root, SOURCES[LAB][stream_family[nas]], RADSEC_CERTS[nas])
            for nas in BRANCHES:
                for session, cert, vlan in ((SESSION_A, "a", 10), (SESSION_B, "b", 20)):
                    grant = m1.authenticate(root, db, SOURCES[LAB][stream_family[nas]], "TLS1.3",
                                            cert=cert, expected_vlan=vlan,
                                            send_fn=streams[nas].send)
                    inventories[nas].grants[session] = grant
                    rd.account(streams[nas], m2.START, session, grant, enforcement.SHARED)
            owners = {(nas, session): inventories[nas].grants[session]
                      for nas in BRANCHES for session in (SESSION_A, SESSION_B)}
            enforcement.owners(db, owners, nas_key=NAS_SECRET)

            def start(nas, session=SESSION_A, **options):
                grant = options.pop("grant", None) or inventories[nas].grants[session]
                return radsec_operator(binary, config, nas, session, grant, **options)

            def quiet():
                rd.check_no_request(*raw.values())

            for nas in BRANCHES:
                with start(nas) as proc:
                    rd.expect_result(proc, "ineligible")
            quiet()
            m3.revoke(binary, root / "test.db", expected=2)
            committed = m3.snapshot(db)

            for token in (m3.VIEWER, m3.DISABLED):
                for nas in BRANCHES:
                    with start(nas, token=token) as proc:
                        rd.expect_result(proc, "denied")
            for nas in (SPARE, "missing"):
                with radsec_operator(binary, config, nas, SESSION_A,
                                     inventories[LAB].grants[SESSION_A]) as proc:
                    rd.expect_result(proc, "ineligible")
            for nas in BRANCHES:
                with start(nas, SESSION_B) as proc:
                    rd.expect_result(proc, "ineligible")
                with start(nas, selectors=None) as proc:
                    rd.expect_result(proc, "ineligible")
            for nas, other in ((LAB, OTHER), (OTHER, LAB)):
                with start(nas, grant=inventories[other].grants[SESSION_A]) as proc:
                    rd.expect_result(proc, "ineligible")
                with start(nas) as proc:
                    observation = inventories[nas].observe(proc, SESSION_A)
                    enforcement.send(proc, {**observation, "nas": other})
                    rd.expect_result(proc, "ineligible")
            quiet()

            # Simultaneous reverse Disconnects on both pinned streams.
            with start(LAB) as first, start(OTHER) as second:
                obs_first = inventories[LAB].observe(first, SESSION_A)
                obs_second = inventories[OTHER].observe(second, SESSION_A)
                enforcement.send(first, obs_first)
                enforcement.send(second, obs_second)
                req_first = radsec_request(streams[LAB], inventories[LAB], SESSION_A, obs_first)
                req_second = radsec_request(streams[OTHER], inventories[OTHER], SESSION_A, obs_second)
                # The other branch's stream stays silent for this branch's request.
                radsec_answer(streams[OTHER], req_second, lab_disconnect.NAK)
                rd.expect_result(second, "nak")
                radsec_answer(streams[LAB], req_first, lab_disconnect.ACK)
                rd.expect_result(first, "ack")
            quiet()
            with start(OTHER) as proc:
                observation = inventories[OTHER].observe(proc, SESSION_A)
                enforcement.send(proc, observation)
                radsec_answer(streams[OTHER],
                              radsec_request(streams[OTHER], inventories[OTHER], SESSION_A,
                                             observation),
                              lab_disconnect.ACK)
                rd.expect_result(proc, "ack")
            quiet()
            enforcement.owners(db, owners, nas_key=NAS_SECRET)
            scoped_audit(binary, db, enforcement.SHARED)
            assert m3.snapshot(db) == committed

            # A configured target whose control socket is gone reports
            # unavailable and never relays to the other branch.
            (root / RADSEC_SOCKETS[OTHER]).unlink()
            with start(OTHER) as proc:
                rd.expect_result(proc, "unavailable")
            quiet()
        finally:
            for sock in raw.values():
                sock.close()
    for name in RADSEC_SOCKETS.values():
        assert not (root / name).exists(), "Shutdown left a control socket behind"

    # Duplicate NAS entries and aliased socket spellings fail before dispatch.
    env = dict(os.environ, RADIX_TEST_SECRET=NAS_SECRET.decode())
    config = root / "radix.toml"
    for block in (
        disconnect + radsec_targets({LAB: "third.sock"}),
        radsec_targets({LAB: "lab-control.sock", OTHER: "./lab-control.sock"}),
        radsec_targets({LAB: "lab-control.sock", OTHER: "sub/../lab-control.sock"}),
    ):
        config.write_text(base + block)
        result = subprocess.run([binary, "--config", config], env=env,
                                capture_output=True, timeout=5)
        assert result.returncode != 0 and b"ready" not in result.stderr, block
    print(f"RadSec multi-NAS Disconnect on {stack}: routed both branches, "
          "refused unconfigured, foreign and cross-branch requests")



def in_prepared_namespace():
    if os.environ.get(NETNS_FLAG) == "1":
        return True
    try:
        socket.socket(socket.AF_INET6, socket.SOCK_DGRAM).bind(("::2", 0))
    except OSError:
        return False
    return True


def relaunch_in_namespace(binary, stack):
    """Create a disposable loopback namespace with extra NAS source aliases."""
    family_setup = {
        "ipv4-only": "ip -6 address flush dev lo scope host || true",
        "ipv6-only": "ip -4 address flush dev lo || true",
        "dual-stack": "true",
    }[stack]
    script = f"""
        ip link set dev lo up
        {family_setup}
        if [ "$2" != ipv4-only ]; then
            ip -6 addr add ::2/128 dev lo nodad
            ip -6 addr add ::3/128 dev lo nodad
        fi
        exec setpriv --reuid="$3" --regid="$4" --clear-groups --no-new-privs \
            env -i PATH="$5" HOME="$6" {NETNS_FLAG}=1 python3 -B "$7" "$1" --stack "$2"
    """
    result = subprocess.run(
        ["sudo", "-n", "unshare", "--net", "--", "/bin/bash", "-euc", script, "multi-nas",
         str(binary), stack, str(os.getuid()), str(os.getgid()), os.environ.get("PATH", ""),
         os.environ.get("HOME", ""), str(Path(__file__).resolve())],
        check=False)
    return result.returncode


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--stack", choices=tuple(STACKS))
    args = parser.parse_args()
    if m1.PIPE or not __debug__:
        raise SystemExit("This test requires assertions and loopback sockets")
    binary = args.binary.resolve()
    stacks = [args.stack] if args.stack else list(STACKS)
    for stack in stacks:
        if not in_prepared_namespace():
            if sys.platform != "linux" or relaunch_in_namespace(binary, stack) != 0:
                raise SystemExit(f"Could not prepare an isolated {stack} namespace")
            continue
        with tempfile.TemporaryDirectory() as directory:
            udp_scenario(binary, Path(directory), stack)
        with tempfile.TemporaryDirectory() as directory:
            radsec_scenario(binary, Path(directory), stack)
