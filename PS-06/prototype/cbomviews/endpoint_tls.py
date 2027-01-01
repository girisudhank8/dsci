"""Ask a lab endpoint which key-exchange groups it accepts.

Each question is one ClientHello that offers a single group and sends no key.
A TLS 1.3 server that accepts the group must name it in a HelloRetryRequest
(RFC 8446, 4.1.4). A server that does not must send an alert. No handshake is
completed, no data is sent, and any other reply counts as inconclusive.
"""
import ipaddress
import os
import socket
import struct
from dataclasses import dataclass, field

from .identity import Identity, group_identity
from .model import Finding

GROUPS = {"X25519MLKEM768": 0x11EC, "SecP256r1MLKEM768": 0x11EB, "SecP384r1MLKEM1024": 0x11ED,
          "MLKEM512": 0x0200, "MLKEM768": 0x0201, "MLKEM1024": 0x0202,
          "X25519Kyber768Draft00": 0x6399,      # the draft before ML-KEM, first noted in our Qubit-Guard probe
          "X25519": 0x001D, "X448": 0x001E, "P-256": 0x0017, "P-384": 0x0018, "P-521": 0x0019,
          "ffdhe2048": 0x0100, "ffdhe3072": 0x0101, "ffdhe4096": 0x0102}
TLS12_GROUPS = ("X25519", "P-256", "P-384", "P-521")
ECDHE = (0xC02F, 0xC030, 0xC02B, 0xC02C, 0xCCA8, 0xCCA9, 0xC013, 0xC014, 0xC009, 0xC00A)
RSA = (0x009C, 0x009D, 0x003C, 0x003D, 0x002F, 0x0035)
DHE = (0x009E, 0x009F, 0xCCAA, 0x0067, 0x006B, 0x0033, 0x0039)
SIGNATURES = (0x0403, 0x0503, 0x0603, 0x0807, 0x0808, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601,
              0x0904, 0x0905, 0x0906)
RETRY = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")
REFUSALS = {40, 70, 71}     # handshake_failure, protocol_version, insufficient_security

RSA_TRANSPORT = Identity("RSA", None, "key-transport", "key-exchange")
FFDHE = Identity("DH", None, None, "key-exchange")


class NotInLab(ValueError):
    pass


def check_lab_address(host, allow):
    """Loopback is fine, private ranges only if listed, everything else never."""
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        raise NotInLab(f"{host}: use a literal IP address, names could point outside the lab") from None
    if ip.is_loopback:
        return
    private = ip.is_private and not (ip.is_link_local or ip.is_unspecified or ip.is_multicast or ip.is_reserved)
    if not private or not any(ip in ipaddress.ip_network(n) for n in allow):
        raise NotInLab(f"{host}: not loopback and not in a private range listed under lab.allow")


@dataclass
class EndpointResult:
    address: str
    accepted: list = field(default_factory=list)        # Finding, one per version and group
    refused: list = field(default_factory=list)         # Identity refused in every version asked
    inconclusive: list = field(default_factory=list)    # text
    preferred: Identity | None = None
    clients: list = field(default_factory=list)         # clients.Outcome, one per recorded client
    protocol: str = "TLS"
    also: list = field(default_factory=list)            # SSH: accepted ciphers, MACs and host keys
    lists: dict = field(default_factory=dict)           # SSH: the names exactly as the server sent them


def _u16s(values):
    body = b"".join(struct.pack("!H", v) for v in values)
    return struct.pack("!H", len(body)) + body


def _hello(ciphers, groups, sni, tls13):
    ext = lambda kind, body: struct.pack("!HH", kind, len(body)) + body
    e = ext(13, _u16s(SIGNATURES))
    if sni:
        name = sni.encode()
        e += ext(0, struct.pack("!HBH", len(name) + 3, 0, len(name)) + name)
    if groups:
        e += ext(10, _u16s(groups)) + ext(11, b"\x01\x00")
    if tls13:
        e += ext(43, b"\x02\x03\x04") + ext(51, b"\x00\x00")       # TLS 1.3 only, empty key share
    body = b"\x03\x03" + os.urandom(32) + b"\x20" + os.urandom(32) + _u16s(ciphers) + b"\x01\x00"
    body += struct.pack("!H", len(e)) + e
    message = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(message)) + message


def _read(sock, size):
    data = b""
    while len(data) < size:
        part = sock.recv(size - len(data))
        if not part:
            break
        data += part
    return data


def _ask(host, port, hello, timeout):
    """Return ("alert", code), ("hello", version, cipher, group, is_retry) or ("unclear", reason)."""
    try:
        with socket.create_connection((host, port), timeout) as s:
            s.settimeout(timeout)
            s.sendall(hello)
            head = _read(s, 5)
            body = _read(s, struct.unpack("!H", head[3:])[0]) if len(head) == 5 and head[0] in (21, 22) else b""
    except OSError as error:
        return "unclear", error.__class__.__name__
    if head[:1] == b"\x15" and len(body) >= 2:
        return "alert", body[1]
    if head[:1] != b"\x16" or len(body) < 42 or body[0] != 2:
        return "unclear", "reply is not a TLS server hello"
    version, random, rest = body[4:6], body[6:38], body[39 + body[38]:]
    cipher, extensions, group = struct.unpack("!H", rest[:2])[0], rest[5:], None
    while len(extensions) >= 4:
        kind, size = struct.unpack("!HH", extensions[:4])
        if kind == 51 and size >= 2:
            group = struct.unpack("!H", extensions[4:6])[0]
        extensions = extensions[4 + size:]
    return "hello", version, cipher, group, random == RETRY


def probe(host, port, sni=None, allow=(), timeout=3):
    check_lab_address(host, allow)
    result, outcomes = EndpointResult(f"{host}:{port}"), {}

    def record(identity, version, reply, matches):
        label = f"{version} {identity.name}"
        if reply[0] == "hello" and matches(reply):
            outcome = "accepted"
            result.accepted.append(Finding("endpoint", "accepted", identity, result.address, None, f"{version} probe"))
        elif reply[0] == "alert" and reply[1] in REFUSALS:
            outcome = "refused"
        else:
            outcome = "inconclusive"
            detail = reply[1] if reply[0] == "unclear" else f"alert {reply[1]}" if reply[0] == "alert" else "unexpected hello"
            result.inconclusive.append(f"{result.address}: {label}: {detail}")
        outcomes.setdefault(identity, []).append(outcome)

    first = _ask(host, port, _hello((0x1301, 0x1302, 0x1303), GROUPS.values(), sni, True), timeout)
    if first[0] == "unclear":
        result.inconclusive.append(f"{result.address}: no usable TLS answer ({first[1]})")
        return result
    by_code = {code: name for name, code in GROUPS.items()}
    if first[0] == "hello" and first[4] and first[3] in by_code:
        result.preferred = group_identity(by_code[first[3]])

    for name, code in GROUPS.items():
        reply = _ask(host, port, _hello((0x1301, 0x1302, 0x1303), [code], sni, True), timeout)
        record(group_identity(name), "TLSv1.3", reply, lambda r: r[4] and r[3] == code)
    for name in TLS12_GROUPS:
        reply = _ask(host, port, _hello(ECDHE, [GROUPS[name]], sni, False), timeout)
        record(group_identity(name), "TLSv1.2", reply, lambda r: r[1] == b"\x03\x03" and r[2] in ECDHE)
    for identity, ciphers in ((RSA_TRANSPORT, RSA), (FFDHE, DHE)):
        reply = _ask(host, port, _hello(ciphers, (), sni, False), timeout)
        record(identity, "TLSv1.2", reply, lambda r: r[1] == b"\x03\x03" and r[2] in ciphers)
    result.refused = [i for i, seen in outcomes.items() if set(seen) == {"refused"}]
    return result
