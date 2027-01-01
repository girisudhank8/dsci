"""TEAM-OWNED CORE: what each real client ends up with.

An endpoint can accept post-quantum and still give many clients the old key
exchange, because the result depends on both sides. So we record the first
message of a real client once, on loopback. Then we send that same message to a
lab endpoint and read which group the server picks. The handshake is never
completed. The message holds only public values, no keys and no user data.
"""
import socket
import struct
from dataclasses import dataclass
from pathlib import Path

from .endpoint_ssh import GREETING, KEXINIT, algorithms, read_offer
from .endpoint_tls import DHE, ECDHE, FFDHE, GROUPS, REFUSALS, RSA, RSA_TRANSPORT, _ask, _read, check_lab_address
from .identity import Identity, group_identity, ssh_identities

NAMES = {code: name for name, code in GROUPS.items()} | {0x0103: "ffdhe6144", 0x0104: "ffdhe8192"}
ML_DSA = {0x0904, 0x0905, 0x0906}
SNI, GROUP_LIST, SIGNATURE_LIST, RESUMPTION = 0, 10, 13, 41


def _split(hello):
    """Split a ClientHello message into (everything before the extensions, [(kind, body)])."""
    if len(hello) < 42 or hello[0] != 1 or int.from_bytes(hello[1:4], "big") != len(hello) - 4:
        raise ValueError("not a TLS client hello")
    at = 38                                                     # type, length, version, random
    try:
        at += 1 + hello[at]                                     # session id
        at += 2 + struct.unpack("!H", hello[at:at + 2])[0]      # cipher suites
        at += 1 + hello[at]                                     # compression
        fixed, rest, extensions = hello[4:at], hello[at + 2:], []
        while rest:
            kind, size = struct.unpack("!HH", rest[:4])
            extensions.append((kind, rest[4:4 + size]))
            rest = rest[4 + size:]
    except (IndexError, struct.error):
        raise ValueError("not a TLS client hello") from None
    return fixed, extensions


def _numbers(body):
    return [n for n, in struct.iter_unpack("!H", body[2:2 + (len(body) - 2) // 2 * 2])]


@dataclass(frozen=True)
class Client:
    name: str
    hello: bytes                    # the handshake message, without the record header
    protocol = "TLS"

    def _list(self, kind):
        return next((_numbers(body) for k, body in _split(self.hello)[1] if k == kind), [])

    @property
    def offers(self):
        """The key-exchange groups it supports, as far as we know them."""
        return {group_identity(NAMES[n]) for n in self._list(GROUP_LIST) if n in NAMES}

    @property
    def classical_first(self):
        """It supports post-quantum, but a classical group stands before it in its list."""
        order = [group_identity(NAMES[n]).post_quantum for n in self._list(GROUP_LIST) if n in NAMES]
        return any(order) and not order[0]

    @property
    def checks_ml_dsa(self):
        """Whether it says it can verify post-quantum (ML-DSA) certificates."""
        return bool(ML_DSA & set(self._list(SIGNATURE_LIST)))

    def addressed_to(self, site):
        """The same message for another site name, ready to send."""
        fixed, extensions = _split(self.hello)
        extensions = [(k, b) for k, b in extensions if k not in (SNI, RESUMPTION)]
        if site:
            name = site.encode()
            extensions.insert(0, (SNI, struct.pack("!HBH", len(name) + 3, 0, len(name)) + name))
        body = b"".join(struct.pack("!HH", k, len(b)) + b for k, b in extensions)
        body = fixed + struct.pack("!H", len(body)) + body
        message = b"\x01" + len(body).to_bytes(3, "big") + body
        return b"\x16\x03\x01" + struct.pack("!H", len(message)) + message


@dataclass(frozen=True)
class SshClient:
    name: str
    hello: bytes                    # its SSH_MSG_KEXINIT message
    protocol = "SSH"

    @property
    def lists(self):
        return algorithms(self.hello)

    @property
    def _order(self):
        return [ssh_identities(n)[0] for n in self.lists["kex"]]

    @property
    def offers(self):
        return {i for i in self._order if i.resolved}

    @property
    def classical_first(self):
        order = [i.post_quantum for i in self._order if i.resolved]
        return any(order) and not order[0]

    @property
    def checks_ml_dsa(self):
        return any("mldsa" in n.replace("-", "") for n in self.lists["host_key"])


@dataclass(frozen=True)
class Outcome:
    client: Client | SshClient
    result: str                     # post-quantum | classical | refused | unclear
    identity: Identity | None = None
    detail: str = ""


def record(port=0, timeout=60, ready=lambda port: None):
    """Wait for one client on loopback and return its first message. `ready` is told the port."""
    with socket.create_server(("127.0.0.1", port)) as server:
        server.settimeout(timeout)
        ready(server.getsockname()[1])
        connection, _ = server.accept()
    with connection:
        connection.settimeout(timeout)
        message = b""
        while len(message) < 4 or len(message) < 4 + int.from_bytes(message[1:4], "big"):
            head = _read(connection, 5)
            if len(head) < 5 or head[0] != 22:
                raise ValueError("that was not a TLS client")
            message += _read(connection, struct.unpack("!H", head[3:])[0])
    _split(message)
    return message


def record_ssh(port=0, timeout=60, ready=lambda port: None):
    """The same for an SSH client. Its random value is blanked, because nothing needs it."""
    with socket.create_server(("127.0.0.1", port)) as server:
        server.settimeout(timeout)
        ready(server.getsockname()[1])
        connection, _ = server.accept()
    with connection:
        connection.settimeout(timeout)
        connection.sendall(GREETING)
        try:
            message = read_offer(connection)
        except (ValueError, ConnectionError):
            raise ValueError("that was not an SSH client") from None
    return message[:1] + bytes(16) + message[17:]


def agree(client, result):
    """What an SSH client gets. Both lists are known, and the rule is fixed: the first name in the
    client's list that the server has too (RFC 4253, 7.1). So nothing more has to be sent."""
    ours, theirs = client.lists, result.lists
    common = {kind: next((n for n in ours[kind] if n in theirs[kind]), None) for kind in ours}
    for kind, words in (("kex", "key exchange"), ("host_key", "host key type"), ("cipher_in", "cipher"), ("cipher_out", "cipher")):
        if common[kind] is None:
            return Outcome(client, "refused", None, f"no common {words}")
    identity = ssh_identities(common["kex"])[0]
    if not identity.resolved:
        return Outcome(client, "unclear", None, f"both agree on {common['kex']}, which we do not know")
    return Outcome(client, "post-quantum" if identity.post_quantum else "classical", identity)


def save(client, path, note):
    text = client.hello.hex()
    lines = [text[i:i + 100] for i in range(0, len(text), 100)]
    Path(path).write_text(f"# {note}\n" + "\n".join(lines) + "\n", encoding="utf-8")


def load(path):
    path = Path(path)
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    try:
        hello = bytes.fromhex("".join(x for x in lines if not x.startswith("#")))
        if hello[:1] == bytes([KEXINIT]):
            algorithms(hello)
            return SshClient(path.stem, hello)
        client = Client(path.stem, hello)
        _split(hello)
    except ValueError:
        raise ValueError(f"{path.name} is not a recorded client; make one with: python -m cbomviews record") from None
    return client


def replay(client, host, port, site=None, allow=(), timeout=3):
    """Send the client's first message to a lab endpoint and see what the server picks."""
    check_lab_address(host, allow)
    reply = _ask(host, port, client.addressed_to(site), timeout)
    if reply[0] == "alert":
        return Outcome(client, "refused" if reply[1] in REFUSALS else "unclear", None, f"alert {reply[1]}")
    if reply[0] == "unclear":
        return Outcome(client, "unclear", None, reply[1])
    _, version, cipher, group, _ = reply
    if group is None and version == b"\x03\x03":                # TLS 1.2 has no post-quantum key exchange
        for suites, identity in ((ECDHE, Identity("ECDH", None, None, "key-exchange")), (RSA, RSA_TRANSPORT), (DHE, FFDHE)):
            if cipher in suites:
                return Outcome(client, "classical", identity, "TLSv1.2")
    if group not in NAMES:
        return Outcome(client, "unclear", None, f"the server picked something we do not know (group {group}, cipher {cipher:#x})")
    identity = group_identity(NAMES[group])
    return Outcome(client, "post-quantum" if identity.post_quantum else "classical", identity)
