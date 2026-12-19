"""A06/A08/A10. Reuse a synthetic reverse TLS stream after session reassignment."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path
import secrets
import socket
import ssl
import tempfile

from lab_disconnect import ACK, NAK, LabDisconnect
import m1_lab as lab
import m2


class PinMismatch(PermissionError):
    pass


@contextmanager
def channel(root, ip, cert):
    # Only the fixture's NAS initiates TCP. Control requests flow back to it.
    family = {lab.V4: socket.AF_INET, lab.V6: socket.AF_INET6}[ip]
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.verify_mode = ssl.CERT_REQUIRED
    client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    for ctx, leaf in ((server, "server"), (client, cert)):
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.load_verify_locations(root / "ca.pem")
        ctx.load_cert_chain(root / f"{leaf}.pem", root / f"{leaf}.key")
    pin = ssl.PEM_cert_to_DER_cert((root / "a.pem").read_text())

    with socket.socket(family) as listener, socket.socket(family) as outgoing:
        for sock in (listener, outgoing):
            sock.settimeout(3)
            sock.bind((ip, 0))
        listener.listen(1)
        outgoing.connect(listener.getsockname())
        incoming, addr = listener.accept()
        with incoming:
            assert addr == outgoing.getsockname()
            incoming.settimeout(3)
            with server.wrap_socket(incoming, server_side=True, do_handshake_on_connect=False) as control, \
                    client.wrap_socket(outgoing, server_hostname="radix.test",
                                       do_handshake_on_connect=False) as nas:
                with ThreadPoolExecutor(max_workers=1) as pool:
                    handshake = pool.submit(control.do_handshake)
                    nas.do_handshake()
                    handshake.result()
                assert control.version() == nas.version() == "TLSv1.3"
                if control.getpeercert(binary_form=True) != pin:
                    raise PinMismatch("Unexpected synthetic NAS certificate")
                yield control, nas


def frame(stream):
    def exact(length):
        data = bytearray()
        while len(data) < length:
            chunk = stream.recv(length - len(data))
            if not chunk:
                raise EOFError("Incomplete synthetic control frame")
            data.extend(chunk)
        return bytes(data)

    header = exact(4)
    size = int.from_bytes(header[2:], "big")
    if not 20 <= size <= 4096:
        raise ValueError("Invalid synthetic control length")
    return header + exact(size - 4)


@contextmanager
def verified_channel(ip):
    # Keep the transport CA and pin independent of the revoked device credentials.
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        lab.fixtures(root)
        try:
            with channel(root, ip, "b"):
                raise AssertionError("Accepted an unpinned NAS from the same CA")
        except PinMismatch:
            pass
        with channel(root, ip, "a") as pair:
            yield pair


def replay(pair, exchange, slots, reassign):
    control, nas = pair
    key = ("lab", exchange.session)
    assert slots[key] == exchange.grant
    wire = exchange.request()
    # Split the first header, then queue a complete duplicate behind it.
    control.sendall(wire[:2])
    control.sendall(wire[2:] + wire)
    first = exchange.answer(frame(nas), slots)
    assert first == exchange.response(wire, ACK) and key not in slots
    reassign()
    assert slots[key] != exchange.grant
    expected = slots.copy()
    second = exchange.answer(frame(nas), slots)
    assert second == exchange.response(wire, NAK) and slots == expected
    # Read the coalesced replies separately. Withhold the first ACK from the
    # driver and report only the peer's rejection of the delayed duplicate.
    nas.sendall(first + second)
    assert frame(control) == first
    reply = frame(control)
    assert reply == second
    return dict(id=exchange.nonce.hex(), request=wire.hex(), response=reply.hex())


def exercise(ip):
    key = ("lab", m2.SESSION + b"-reuse")
    a, b = (secrets.token_hex(16).encode() for _ in range(2))
    slots = {key: a, ("other", key[1]): b}
    observation = dict(nas=key[0], session=key[1].hex(), grant=a.decode())
    exchange = LabDisconnect(observation, secrets.token_hex(16))
    with verified_channel(ip) as pair:
        evidence = replay(pair, exchange, slots, lambda: slots.update({key: b}))
    assert bytes.fromhex(evidence["response"])[0] == NAK
    assert slots == {key: b, ("other", key[1]): b}
    print(f"{ip} synthetic TLS control reuse passed, endpoint traffic unknown")


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Assertions required")
    for address in (lab.V4, lab.V6):
        exercise(address)
