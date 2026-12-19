"""A08. A single-question radix.test fixture, independent of the host resolver."""
import secrets
import socket
import struct

import m1_lab as lab


LOOPBACK = {4: (socket.AF_INET, lab.V4), 6: (socket.AF_INET6, lab.V6)}
QTYPE = {4: 1, 6: 28}
QNAME = b"\x05radix\x04test\x00"


class LabDNS:
    def __init__(self, family, *, pipe):
        self.family = self.record = family
        self.pipe = pipe
        self.queries = 0

    def answer(self, request, *, addresses=LOOPBACK, recursion_desired=False):
        # Accept only one IN question of the selected type, even during failures.
        flags = 0x0100 if recursion_desired else 0
        assert request[2:] == (struct.pack("!5H", flags, 1, 0, 0, 0) + QNAME
                               + struct.pack("!HH", QTYPE[self.family], 1))
        self.queries += 1
        count = int(self.record is not None)
        response = request[:2] + struct.pack("!5H", 0x8400 | flags, 1, count, 0, 0) + request[12:]
        if not count:
            return response
        data = socket.inet_pton(*addresses[self.record])
        # Owner points to the question at byte 12. Use a zero TTL for recovery.
        return response + struct.pack("!HHHIH", 0xc00c, QTYPE[self.record], 1, 0, len(data)) + data

    def exchange(self, request):
        if self.pipe:
            return self.answer(request)
        af, ip = LOOPBACK[self.family]
        with socket.socket(af, socket.SOCK_DGRAM) as peer, socket.socket(af, socket.SOCK_DGRAM) as client:
            for endpoint in (peer, client):
                endpoint.settimeout(2)
                endpoint.bind((ip, 0))
            client.connect(peer.getsockname())
            client.send(request)
            wire, source = peer.recvfrom(512)
            assert source == client.getsockname()
            peer.sendto(self.answer(wire), source)
            return client.recv(512)

    def __call__(self, name):
        assert name == "radix.test"
        ident = secrets.randbits(16)
        kind = QTYPE[self.family]
        question = QNAME + struct.pack("!HH", kind, 1)
        reply = self.exchange(struct.pack("!6H", ident, 0, 1, 0, 0, 0) + question)
        # Require exactly one matching answer in the fixture's fixed wire format.
        width = 4 if self.family == 4 else 16
        prefix = (struct.pack("!6H", ident, 0x8400, 1, 1, 0, 0) + question
                  + struct.pack("!HHHIH", 0xc00c, kind, 1, 0, width))
        if len(reply) != len(prefix) + width or not reply.startswith(prefix):
            raise socket.gaierror(socket.EAI_NONAME, "Missing or mismatched lab DNS answer")
        af, expected = LOOPBACK[self.family]
        address = socket.inet_ntop(af, reply[len(prefix):])
        assert address == expected
        return address
