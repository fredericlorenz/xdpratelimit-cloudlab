#!/usr/bin/env python3
"""Stateless UDP return-path proof for the optional XDP admission gate."""

import argparse
import ctypes
import ctypes.util
import hashlib
import hmac
import ipaddress
import logging
import os
import secrets
import socket
import struct
import time

REQUEST = b"RVQ1"
CHALLENGE = b"RVC1"
RESPONSE = b"RVR1"
ACK = b"RVA1"
PACKET_LENGTH = 40
DEFAULT_COOKIE_LIFETIME_SECONDS = 10
COOKIE_LIFETIME_NS = DEFAULT_COOKIE_LIFETIME_SECONDS * 1_000_000_000
DOMAIN = b"rl-source-validation-v1"


class AdmissionMap:
    """One persistent libbpf descriptor for short-lived admission permits."""

    def __init__(self, pin):
        library = ctypes.util.find_library("bpf") or "libbpf.so.1"
        self.lib = ctypes.CDLL(library, use_errno=True)
        self.lib.bpf_obj_get.argtypes = [ctypes.c_char_p]
        self.lib.bpf_obj_get.restype = ctypes.c_int
        self.lib.bpf_map_update_elem.argtypes = [ctypes.c_int, ctypes.c_void_p,
                                                 ctypes.c_void_p, ctypes.c_uint64]
        self.lib.bpf_map_update_elem.restype = ctypes.c_int
        self.fd = self.lib.bpf_obj_get(os.fsencode(pin))
        if self.fd < 0:
            error = ctypes.get_errno() or -self.fd
            raise OSError(error, os.strerror(error), str(pin))

    def authorize(self, source, expires_ns):
        key = (ctypes.c_ubyte * 4).from_buffer_copy(
            ipaddress.IPv4Address(source).packed)
        value = ctypes.c_uint64(expires_ns)
        result = self.lib.bpf_map_update_elem(self.fd, ctypes.byref(key),
                                              ctypes.byref(value), 0)
        if result:
            error = ctypes.get_errno() or -result
            raise OSError(error, os.strerror(error), source)

    def __enter__(self):
        return self

    def __exit__(self, _kind, _value, _traceback):
        os.close(self.fd)


def _tag(secret, source, destination, port, body):
    message = (DOMAIN + ipaddress.IPv4Address(source).packed +
               ipaddress.IPv4Address(destination).packed + struct.pack("!H", port) + body)
    return hmac.new(secret, message, hashlib.sha256).digest()[:16]


def make_challenge(secret, source, destination, port, request, now_ns=None):
    if len(request) != PACKET_LENGTH or not request.startswith(REQUEST):
        return None
    issued_ns = time.monotonic_ns() if now_ns is None else now_ns
    body = struct.pack("!Q", issued_ns) + request[4:16]
    return CHALLENGE + body + _tag(secret, source, destination, port, body)


def response_expiry(secret, source, destination, port, response, now_ns=None,
                    lifetime_ns=COOKIE_LIFETIME_NS):
    """Return the signed absolute expiry, or None for an invalid response."""
    if len(response) != PACKET_LENGTH or not response.startswith(RESPONSE):
        return None
    issued_ns = struct.unpack("!Q", response[4:12])[0]
    current_ns = time.monotonic_ns() if now_ns is None else now_ns
    if issued_ns > current_ns or current_ns - issued_ns >= lifetime_ns:
        return None
    body = response[4:24]
    expected = _tag(secret, source, destination, port, body)
    if not hmac.compare_digest(response[24:], expected):
        return None
    return issued_ns + lifetime_ns


def handle_packet(payload, peer, destination, port, secret, admission_map,
                  lifetime_ns=COOKIE_LIFETIME_NS):
    if len(payload) != PACKET_LENGTH:
        return None
    source = peer[0]
    if payload.startswith(REQUEST):
        return make_challenge(secret, source, destination, port, payload)
    if not payload.startswith(RESPONSE):
        return None
    expires_ns = response_expiry(secret, source, destination, port, payload,
                                 lifetime_ns=lifetime_ns)
    if expires_ns is None:
        return None
    try:
        admission_map.authorize(source, expires_ns)
    except OSError as error:
        logging.error("could not grant admission to %s: %s", source, error)
        return None
    return ACK + payload[12:24]


def validate_client(source, destination, port, interface=None):
    nonce = secrets.token_bytes(12)
    request = REQUEST + nonce + secrets.token_bytes(24)
    peer = (destination, port)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        if interface:
            client.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE,
                              interface.encode() + b"\0")
        client.bind((source, 0))
        client.settimeout(2)
        for _ in range(3):
            client.sendto(request, peer)
            try:
                reply, sender = client.recvfrom(2048)
            except socket.timeout:
                continue
            if (sender != peer or len(reply) != PACKET_LENGTH or
                    not reply.startswith(CHALLENGE) or reply[12:24] != nonce):
                continue
            client.sendto(RESPONSE + reply[4:], peer)
            try:
                acknowledgement, sender = client.recvfrom(2048)
            except socket.timeout:
                continue
            if sender == peer and acknowledgement == ACK + nonce:
                return
    raise TimeoutError("sender validation did not complete")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True)
    parser.add_argument("--destination", required=True)
    parser.add_argument("--port", required=True, type=int)
    parser.add_argument("--interface")
    args = parser.parse_args(argv)
    for label, address in (("source", args.source), ("destination", args.destination)):
        try:
            ipaddress.IPv4Address(address)
        except ipaddress.AddressValueError as error:
            parser.error(f"invalid {label}: {error}")
    if not 1 <= args.port <= 65535:
        parser.error("port must be in 1..65535")
    validate_client(args.source, args.destination, args.port, args.interface)


if __name__ == "__main__":
    main()
