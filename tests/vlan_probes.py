"""A09–A11 traffic witnesses in the four isolated endpoint namespaces."""
from contextlib import ExitStack
import json
import os
from pathlib import Path
import secrets
import select
import socket
import sys
import time


ROOT = Path("/run/radix-lab")
PORT = 18080
SUFFIX = {"A": 11, "B": 12, "R10": 110, "R20": 120}
TARGET = {"A": "R10", "B": "R20"}
FAMILIES = {4: socket.AF_INET, 6: socket.AF_INET6}
ROTATED = "2001:db8:1::21"
PHASES = ("isolated", "admitted", "rotated", "offline", "nak", "ack_only", "revoked",
          "removed", "late")
ROTATED_PHASES = ("rotated", "offline", "nak", "ack_only", "revoked", "removed")
CUT_OFF = ("removed", "late")


def address(role, version, phase=None):
    # After late accounting, explicitly bind new probes to the deprecated
    # address again. Both addresses remain assigned throughout removal.
    if role == "A" and version == 6 and phase in ROTATED_PHASES:
        return ROTATED
    prefix = {4: "192.0.2.", 6: "2001:db8:1::"}[version]
    return prefix + str(SUFFIX[role])


def marker(name):
    return ROOT / f"probe-{name}"


def publish(name, events):
    pending = marker(name + ".tmp")
    pending.write_text(json.dumps(events))
    pending.rename(marker(name))


def wait(names, seconds=20):
    deadline = time.monotonic() + seconds
    for name in names:
        while not marker(name).exists():
            if time.monotonic() > deadline:
                raise TimeoutError(f"Missing evidence for {name}")
            time.sleep(0.02)


def bound_socket(role, version, kind=socket.SOCK_STREAM, *, phase=None):
    sock = socket.socket(FAMILIES[version], kind)
    sock.settimeout(3)
    sock.bind((address(role, version, phase), PORT if role in TARGET.values() else 0))
    return sock


def resource(role):
    owner = next(client for client, target in TARGET.items() if target == role)
    with ExitStack() as stack:
        listeners = {stack.enter_context(bound_socket(role, v)): v for v in FAMILIES}
        datagrams = {stack.enter_context(bound_socket(role, v, socket.SOCK_DGRAM)): v
                     for v in FAMILIES}
        for listener in listeners:
            listener.listen()
        marker("ready-" + role).touch()
        connections = {}
        receipts, delivered = [], []
        deadline = time.monotonic() + 120
        phases = iter(PHASES)
        phase = next(phases)
        while True:
            if time.monotonic() > deadline:
                raise TimeoutError(f"{role} did not receive the stop signal")
            ready, _, _ = select.select([*listeners, *connections, *datagrams], [], [], 0.02)
            for sock in ready:
                if sock in datagrams:
                    version = datagrams[sock]
                    payload, source = sock.recvfrom(17)
                    if source[0] != address(owner, version, phase) or len(payload) != 16:
                        raise AssertionError(f"{role} received unexpected IPv{version} UDP")
                    delivered.append([version, payload.hex()])
                    continue
                if sock in listeners:
                    conn, source = sock.accept()
                    stack.enter_context(conn)
                    conn.settimeout(2)
                    version = listeners[sock]
                    if source[0] != address(owner, version, phase):
                        raise AssertionError(f"{role} accepted an unexpected IPv{version} source")
                    connections[conn] = (version, source[0], source[1])
                    continue
                payload = sock.recv(16)
                if not payload:
                    del connections[sock]
                    sock.close()
                    continue
                while len(payload) < 16:
                    chunk = sock.recv(16 - len(payload))
                    if not chunk:
                        raise EOFError("Incomplete probe")
                    payload += chunk
                receipts.append([*connections[sock], payload.hex()])
                sock.sendall(payload)
            # Drain queued packets before reporting, including at shutdown.
            if ready:
                continue
            if marker("stop").exists():
                break
            # Silence from a dead resource must never count as isolation.
            if phase and marker("collect-" + phase).exists():
                if not all(s.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN) for s in listeners):
                    raise RuntimeError("Missing resource listener")
                publish(f"{phase}-{role}", [receipts, delivered])
                receipts, delivered = [], []
                phase = next(phases, None)
        if phase or receipts or delivered:
            raise AssertionError("Incomplete witness or late delivery")


def echo(sock, version, replies):
    nonce = secrets.token_bytes(16)
    sock.sendall(nonce)
    reply = bytearray()
    while len(reply) < len(nonce):
        data = sock.recv(len(nonce) - len(reply))
        if not data:
            raise EOFError("Unexpected close during a probe")
        reply.extend(data)
    if reply != nonce:
        raise AssertionError("Unrelated TCP reply")
    replies.append([version, *sock.getsockname()[:2], nonce.hex()])


def blocked(role, target, version, phase):
    # Neighbours are permanent on these test links. Reject a connect even if
    # the resource never answers at the application layer.
    for _ in range(2):
        with bound_socket(role, version, phase=phase) as sock:
            sock.settimeout(0.5)
            try:
                sock.connect((address(target, version), PORT))
            except TimeoutError:
                continue
            raise AssertionError(f"Unexpected IPv{version} connection from {role} to {target}")


def client(role):
    target = TARGET[role]
    other = "R20" if target == "R10" else "R10"
    with ExitStack() as stack:
        held = {}
        marker("ready-" + role).touch()
        for phase in PHASES:
            wait(["start-" + phase], 90)
            replies, denied, sent = [], [], []
            for version in FAMILIES:
                # A TCP handshake can fail on the return path alone. Send
                # independent one-way challenges before the timed TCP probes.
                with bound_socket(role, version, socket.SOCK_DGRAM, phase=phase) as udp:
                    for receiver in TARGET.values():
                        nonce = secrets.token_bytes(16)
                        if udp.sendto(nonce, (address(receiver, version), PORT)) != len(nonce):
                            raise OSError("Incomplete UDP probe")
                        sent.append([version, receiver, nonce.hex()])
                destination = (address(target, version), PORT)
                if phase == "admitted":
                    held[version] = stack.enter_context(bound_socket(role, version))
                    held[version].connect(destination)
                # The original flow must retain its source after deprecation,
                # including during the final write that should be blocked.
                if phase != "isolated" and held[version].getsockname()[0] != address(role, version):
                    raise AssertionError(f"Changed source on {role}'s held IPv{version} flow")
                if phase in CUT_OFF and role == "A":
                    # Require a write on the original connection and a read
                    # timeout. The resource independently reports delivery.
                    sock = held[version]
                    sock.sendall(secrets.token_bytes(16))
                    sock.settimeout(1)
                    try:
                        sock.recv(16)
                    except TimeoutError:
                        pass
                    else:
                        raise AssertionError(f"Unexpected response on A's old IPv{version} flow")
                    denied.append([version, "held"])
                    blocked(role, target, version, phase)
                    denied.append([version, "fresh"])
                elif phase == "isolated":
                    blocked(role, target, version, phase)
                    denied.append([version, "fresh"])
                else:
                    echo(held[version], version, replies)
                    with bound_socket(role, version, phase=phase) as fresh:
                        fresh.connect(destination)
                        echo(fresh, version, replies)
                blocked(role, other, version, phase)
                denied.append([version, "cross"])
            publish(f"{phase}-{role}", [replies, denied, sent])


def worker(role):
    if (sys.platform != "linux" or os.geteuid() == 0 or role not in SUFFIX
            or {name for _, name in socket.if_nameindex()} != {"lo", "eth0"}):
        raise SystemExit("Expected a disposable endpoint namespace")
    (client if role in TARGET else resource)(role)


def check(phase):
    if phase not in PHASES:
        raise ValueError("Unknown traffic phase")
    wait(["ready-" + name for name in SUFFIX])
    marker("start-" + phase).touch()
    wait([f"{phase}-{name}" for name in TARGET])
    marker("collect-" + phase).touch()
    wait([f"{phase}-{name}" for name in TARGET.values()])
    for sender, receiver in TARGET.items():
        replies, denied, sent = json.loads(marker(f"{phase}-{sender}").read_text())
        receipts, delivered = json.loads(marker(f"{phase}-{receiver}").read_text())
        allowed = phase != "isolated" and not (phase in CUT_OFF and sender == "A")
        # Check the held and fresh peer addresses seen by the resource in order.
        expected = [(v, address(sender, v, when)) for v in (4, 6)
                    for when in ("admitted", phase)] if allowed else []
        paths = ["cross"] if allowed else ["fresh", "cross"]
        if phase in CUT_OFF and sender == "A":
            paths.insert(0, "held")
        if denied != [[v, path] for v in (4, 6) for path in paths]:
            raise AssertionError(f"Incomplete isolation checks for {sender} during {phase}")
        if replies != receipts or [(v, source) for v, source, _, _ in receipts] != expected:
            raise AssertionError(f"Incomplete or unexpected traffic for {sender} during {phase}")
        if allowed:
            baseline, _ = json.loads(marker(f"admitted-{receiver}").read_text())
            for index in (0, 2):
                held, fresh = receipts[index:index + 2]
                if held[:3] != baseline[index][:3] or fresh[:3] == held[:3]:
                    raise AssertionError(f"Unexpected TCP connection for {sender} during {phase}")
        if [(v, r) for v, r, _ in sent] != [(v, r) for v in (4, 6) for r in TARGET.values()]:
            raise AssertionError(f"Incomplete UDP probes from {sender} during {phase}")
        expected_udp = [[v, nonce] for v, r, nonce in sent if allowed and r == receiver]
        if sorted(delivered) != expected_udp:
            raise AssertionError(f"Missing or forbidden UDP at {receiver} during {phase}")
        print(f"{phase} {sender} IPv4 + IPv6 TCP replies and receipts: {len(receipts)},"
              f" blocked checks: {', '.join(paths)}, UDP sent/received: {len(sent)}/{len(delivered)}",
              file=sys.stderr, flush=True)


def finish():
    marker("stop").touch()
