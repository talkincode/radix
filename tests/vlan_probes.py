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
          "removed", "stop_failed", "late")
ROTATED_PHASES = PHASES[PHASES.index("rotated"):PHASES.index("late")]
CUT_OFF = ("removed", "stop_failed", "late")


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


def blocked_stream(sock, version, label):
    # A send alone cannot establish whether a packet got through. The
    # resource must also report no receipts for this phase.
    sock.sendall(secrets.token_bytes(16))
    sock.settimeout(1)
    try:
        sock.recv(16)
    except TimeoutError:
        return [version, label, *sock.getsockname()[:2]]
    raise AssertionError(f"Unexpected response or EOF on A's {label} IPv{version} flow")


def client(role):
    target = TARGET[role]
    other = "R20" if target == "R10" else "R10"
    with ExitStack() as stack:
        held = {v: [] for v in FAMILIES}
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
                if phase == "admitted" or (role == "A" and version == 6 and phase == "rotated"):
                    stream = stack.enter_context(bound_socket(role, version, phase=phase))
                    stream.connect(destination)
                    held[version].append((phase, stream))
                if phase in CUT_OFF and role == "A":
                    for label, stream in held[version]:
                        denied.append(blocked_stream(stream, version, label))
                    blocked(role, target, version, phase)
                    denied.append([version, "fresh"])
                elif phase == "isolated":
                    blocked(role, target, version, phase)
                    denied.append([version, "fresh"])
                else:
                    for _, stream in held[version]:
                        echo(stream, version, replies)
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


def original_flow(sender, receiver, version, label):
    # The held challenge precedes the fresh one on each source address.
    baseline, _ = json.loads(marker(f"{label}-{receiver}").read_text())
    expected = [version, address(sender, version, label)]
    for row in baseline:
        if row[:2] == expected:
            return row[:3]
    raise AssertionError(f"Missing {label} baseline for {sender} IPv{version}")


def check_tcp(phase, sender, receiver, replies, denied, receipts):
    # Match each held socket against the resource's first observation of it.
    # In particular, a fresh socket on the same address cannot substitute.
    cutoff = phase in CUT_OFF and sender == "A"
    expected_denials = []
    remaining = iter(receipts)
    if replies != receipts or any(len(row) != 4 for row in receipts):
        raise AssertionError(f"Unmatched TCP receipts for {sender} during {phase}")
    for version in (4, 6):
        sources = {}
        if phase != "isolated":
            sources["admitted"] = original_flow(sender, receiver, version, "admitted")
            if sender == "A" and version == 6 and phase != "admitted":
                sources["rotated"] = original_flow(sender, receiver, version, "rotated")
        for label, source in sources.items():
            if cutoff:
                expected_denials.append([version, label, *source[1:]])
            elif next(remaining, [])[:3] != source:
                raise AssertionError(f"Changed {label} connection for {sender} during {phase}")
        if cutoff or phase == "isolated":
            expected_denials.append([version, "fresh"])
        else:
            fresh = next(remaining, [])[:3]
            if fresh[:2] != [version, address(sender, version, phase)] or fresh in sources.values():
                raise AssertionError(f"Unexpected fresh connection for {sender} during {phase}")
        expected_denials.append([version, "cross"])
    if next(remaining, None) is not None or denied != expected_denials:
        raise AssertionError(f"Incomplete or unexpected TCP evidence for {sender} during {phase}")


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
        check_tcp(phase, sender, receiver, replies, denied, receipts)
        paths = list(dict.fromkeys(row[1] for row in denied))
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
