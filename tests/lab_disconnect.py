"""Synthetic Disconnect frames for enforcement.py. No configurable peer or secret."""
import hashlib
import hmac
import socket
import struct

import m1
import m1_lab as lab
import m2
from m0 import ZERO, attr


ACK, NAK = 41, 42
INVALID = ("wrong_id", "stale", "nas", "session", "class", "request_tag", "request_mac",
           "reply_tag", "reply_mac", "identifier", "proxy_state", "duplicate_proxy",
           "missing_mac", "unrelated_code", "truncated", "padding", "wrong_transport")


def _flip(value):
    return bytes([value[0] ^ 1]) + value[1:]


def _frame(code, identifier, attrs, seed, key, *, bad_mac=False):
    # RFC 5176 sections 2.3 and 3.4. The request starts with two zero fields.
    # The response starts with the Request Authenticator and a zero MAC.
    attrs += attr(80, ZERO)
    header = struct.pack("!BBH", code, identifier, 20 + len(attrs))
    mac = hmac.digest(key, header + seed + attrs, "md5")
    attrs = attrs[:-16] + (_flip(mac) if bad_mac else mac)
    tag = hashlib.md5(header + seed + attrs + key).digest()
    return header + tag + attrs


class LabDisconnect:
    def __init__(self, observation, nonce, channel=None):
        self.channel = channel
        self.nonce = bytes.fromhex(nonce)
        self.session = bytes.fromhex(observation["session"])
        self.grant = observation["grant"].encode("ascii")
        assert observation["nas"] == "lab" and self.session.startswith(m2.SESSION)
        assert len(self.nonce) == 16 and len(self.grant) == 32

    def _key(self, fault):
        radsec = self.channel is not None
        if fault == "wrong_transport":
            radsec = not radsec
        return b"radsec" if radsec else lab.KEY

    def request(self, fault=None):
        session = self.session + b"-other" if fault == "session" else self.session
        grant = self.grant
        if fault == "class":
            grant = (b"1" if grant[:1] == b"0" else b"0") + grant[1:]
        attrs = (attr(32, b"other" if fault == "nas" else b"lab") + attr(44, session) + attr(25, grant)
                 + attr(33, self.nonce))
        wire = _frame(40, self.nonce[0], attrs, ZERO, self._key(fault), bad_mac=fault == "request_mac")
        return wire[:4] + _flip(wire[4:]) if fault == "request_tag" else wire

    def response(self, request, code, fault=None):
        state = _flip(self.nonce) if fault == "proxy_state" else self.nonce
        identifier = request[1] ^ 1 if fault == "identifier" else request[1]
        attrs = attr(33, state)
        if fault == "duplicate_proxy":
            attrs *= 2
        if fault == "missing_mac":
            header = struct.pack("!BBH", code, identifier, 20 + len(attrs))
            digest = hashlib.md5(header + request[4:20] + attrs + self._key(fault)).digest()
            return header + digest + attrs
        if fault == "unrelated_code":
            code = 5
        wire = _frame(code, identifier, attrs, request[4:20], self._key(fault),
                      bad_mac=fault == "reply_mac")
        if fault == "reply_tag":
            return wire[:4] + _flip(wire[4:])
        if fault == "padding":
            return wire + b"\0"
        return wire[:-1] if fault == "truncated" else wire

    def answer(self, wire, slots, before_compare=None):
        # This peer accepts just the exact frame for one pending observation.
        if not hmac.compare_digest(wire, self.request()):
            return None
        if before_compare:
            before_compare()
        # Class carries accounting context. Only the separate atomic inventory
        # check protects B if the NAS reuses a session between reads.
        key = ("lab", self.session)
        if slots.get(key) != self.grant:
            return self.response(wire, NAK)
        del slots[key]
        return self.response(wire, ACK)

    def exchange(self, ip, slots, before_compare=None):
        wire = self.request()
        if self.channel is not None:
            assert ip == self.channel.ip
            request = self.channel.to_nas(wire)
            reply = self.answer(request, slots, before_compare)
            assert reply is not None
            reply = self.channel.to_server(reply)
        elif m1.PIPE:
            reply = self.answer(wire, slots, before_compare)
        else:
            family = {lab.V4: socket.AF_INET, lab.V6: socket.AF_INET6}[ip]
            with socket.socket(family, socket.SOCK_DGRAM) as client, \
                    socket.socket(family, socket.SOCK_DGRAM) as peer:
                for endpoint in (client, peer):
                    endpoint.settimeout(1)
                    endpoint.bind((ip, 0))
                client.connect(peer.getsockname())
                peer.connect(client.getsockname())
                client.send(wire)
                reply = self.answer(peer.recv(512), slots, before_compare)
                assert reply is not None
                peer.send(reply)
                reply = client.recv(512)
        assert reply and reply[0] in (ACK, NAK)
        assert hmac.compare_digest(reply, self.response(wire, reply[0]))
        return dict(id=self.nonce.hex(), request=wire.hex(), response=reply.hex())

    def invalid(self, fault, slots, previous):
        # Inject invalid evidence directly into the verifier. Never act on
        # a valid request merely to generate a malformed reply.
        assert fault in INVALID
        if fault == "stale":
            wire = bytes.fromhex(previous["request"])
            reply = bytes.fromhex(previous["response"])
        else:
            wire = self.request(fault)
            reply = self.response(wire, ACK, fault)
        if fault in ("stale", "nas", "session", "class", "request_tag", "request_mac",
                     "wrong_transport"):
            assert self.answer(wire, slots) is None
        nonce = _flip(self.nonce) if fault == "wrong_id" else self.nonce
        return dict(id=nonce.hex(), request=wire.hex(), response=reply.hex())
