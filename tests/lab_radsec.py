"""Paired synthetic RadSec peers for enforcement.py. No external destinations."""
from contextlib import contextmanager
import hashlib
import socket
import ssl
import subprocess
from unittest.mock import patch

import m1
import m1_lab as lab
import m2
import radsec


@contextmanager
def _stream(ip):
    family = {lab.V4: socket.AF_INET, lab.V6: socket.AF_INET6}[ip]
    if m1.PIPE:
        yield None, None
        return
    with socket.socket(family, socket.SOCK_STREAM) as listener, \
            socket.socket(family, socket.SOCK_STREAM) as nas:
        listener.settimeout(2)
        listener.bind((ip, 0))
        listener.listen(1)
        nas.settimeout(2)
        nas.connect(listener.getsockname())
        server, address = listener.accept()
        with server:
            assert address == nas.getsockname()
            server.settimeout(2)
            yield nas, server


def _transfer(data, source, destination):
    # Both ends run synchronously. Transfer one small flight of TLS records.
    assert 0 < len(data) <= 16384
    if m1.PIPE:
        return data
    source.sendall(data)
    received = bytearray()
    while len(received) < len(data):
        chunk = destination.recv(len(data) - len(received))
        if not chunk:
            raise EOFError("Paired RadSec stream closed")
        received.extend(chunk)
    return bytes(received)


class _Channel:
    def __init__(self, root, ip, sockets, cert):
        self.ip = ip
        client, server = sockets
        incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.load_verify_locations(root / "ca.pem")
        ctx.load_cert_chain(root / "server.pem", root / "server.key")
        ctx.num_tickets = 0
        self.server = ctx.wrap_bio(incoming, outgoing, server_side=True)

        def write(data):
            incoming.write(_transfer(data, client, server))

        def read():
            if not outgoing.pending:
                try:
                    self.server.do_handshake()
                except ssl.SSLWantReadError:
                    pass
            return _transfer(outgoing.read(), server, client)

        groups = m1.BOTH if ssl.OPENSSL_VERSION_INFO >= (3, 5) else m1.CLASSICAL
        self.nas = radsec.Nas(root, (write, read), cert=cert, groups=groups)
        self.nas.run(self.nas.tls.do_handshake)
        self.server.do_handshake()
        assert self.server.version() == self.nas.tls.version() == "TLSv1.3"
        pinned = ssl.PEM_cert_to_DER_cert((root / "nas.pem").read_text())
        if self.server.getpeercert(binary_form=True) != pinned:
            raise PermissionError("Unregistered synthetic NAS")

    def to_nas(self, packet):
        self.queue_request(packet)
        return self.nas.reply()

    def queue_request(self, packet, *, trailing=b""):
        # Split the reverse request header across two TLS records.
        assert self.server.write(packet[:2]) == 2
        remaining = packet[2:] + trailing
        assert self.server.write(remaining) == len(remaining)

    def to_server(self, packet):
        assert self.nas.run(self.nas.tls.write, packet) == len(packet)
        return self.read_server_frame()

    def read_server_frame(self):
        header = self.server.read(4)
        assert len(header) == 4
        size = int.from_bytes(header[2:], "big")
        assert 20 <= size <= 4096
        data = self.server.read(size - 4)
        assert len(data) == size - 4
        return header + data

    def interim(self, key, grant):
        # This accounting exchange proves direction and stream reuse only.
        # It cannot change the real Radix accounting or the peer inventory.
        assert key[0] == "lab"
        with patch.object(lab, "KEY", b"radsec"):
            packet = m2.request(m2.INTERIM, grant, session=key[1])
            request = self.to_server(packet)
            assert request == packet
            header = bytes([5, request[1], 0, 20])
            reply = header + hashlib.md5(header + request[4:20] + b"radsec").digest()
            m2.acknowledge(lambda _: self.to_nas(reply), packet)


@contextmanager
def paired(root, ip):
    # Use a dedicated NAS identity distinct from both enrolled devices.
    subprocess.run(["openssl", "req", "-new", "-newkey", "ec", "-pkeyopt",
                    "ec_paramgen_curve:P-256", "-nodes", "-subj", "/CN=lab-nas",
                    "-keyout", "nas.key", "-out", "nas.csr"], cwd=root, capture_output=True,
                   check=True, timeout=10)
    subprocess.run(["openssl", "x509", "-req", "-in", "nas.csr", "-CA", "ca.pem",
                    "-CAkey", "ca.key", "-set_serial", "21", "-days", "2", "-extfile",
                    "client.ext", "-out", "nas.pem"], cwd=root, capture_output=True,
                   check=True, timeout=10)
    for cert, expected in (("untrusted", ssl.SSLCertVerificationError), ("b", PermissionError)):
        with _stream(ip) as sockets:
            try:
                _Channel(root, ip, sockets, cert)
            except expected:
                continue
            raise AssertionError("An unauthorized NAS obtained a control stream")
    with _stream(ip) as sockets:
        yield _Channel(root, ip, sockets, "nas")
