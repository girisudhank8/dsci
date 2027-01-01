"""Ask a lab SSH server what it accepts.

SSH makes this easy: right after the greeting, the server sends its complete list of
algorithms in the clear (RFC 4253, 7.1). One connection is enough, and we stop there.
No key exchange takes place and nobody logs in.
"""
import socket
import struct

from .endpoint_tls import EndpointResult, _read, check_lab_address
from .identity import SSH_KEX, ssh_identities
from .model import Finding

GREETING = b"SSH-2.0-cbomviews\r\n"
KEXINIT = 20
LISTS = {"kex": "key-exchange", "host_key": "signature", "cipher_in": "cipher", "cipher_out": "cipher", "mac_in": "mac", "mac_out": "mac"}
MAX_PACKET = 35000          # RFC 4253, 6.1
SIGNALS = ("ext-info-", "kex-strict-")


def algorithms(message):
    """The lists in an SSH_MSG_KEXINIT message, by name and in order of preference."""
    if len(message) < 17 or message[0] != KEXINIT:
        raise ValueError("not an SSH algorithm list")
    lists, rest = [], message[17:]
    for _ in range(10):
        size = struct.unpack("!I", rest[:4])[0] if len(rest) >= 4 else len(rest)
        if len(rest) < 4 + size:
            raise ValueError("not an SSH algorithm list")
        lists.append([n for n in rest[4:4 + size].decode("ascii", "replace").split(",") if n and not n.startswith(SIGNALS)])
        rest = rest[4 + size:]
    return dict(zip(LISTS, lists))


def _line(sock):
    line = b""
    while not line.endswith(b"\n"):
        byte = sock.recv(1)
        if not byte or len(line) > 1000:
            raise ValueError("no SSH greeting")
        line += byte
    return line


def read_offer(sock):
    """Read the other side's greeting and its KEXINIT message. Text lines may come first."""
    for _ in range(50):
        if _line(sock).startswith(b"SSH-"):
            break
    else:
        raise ValueError("no SSH greeting")
    head = _read(sock, 5)
    size, padding = struct.unpack("!IB", head) if len(head) == 5 else (0, 0)
    if not padding + 1 < size <= MAX_PACKET:
        raise ValueError("not an SSH packet")
    message = _read(sock, size - 1)[:size - 1 - padding]
    algorithms(message)
    return message


def probe(host, port, allow=(), timeout=3):
    check_lab_address(host, allow)
    result = EndpointResult(f"{host}:{port}", protocol="SSH")
    try:
        with socket.create_connection((host, port), timeout) as s:
            s.settimeout(timeout)
            s.sendall(GREETING)
            result.lists = algorithms(read_offer(s))
    except (OSError, ValueError) as error:
        result.inconclusive.append(f"{result.address}: no usable SSH answer ({error if type(error) is ValueError else error.__class__.__name__})")
        return result
    for kind, function in LISTS.items():
        for name in result.lists[kind]:
            for identity in ssh_identities(name, function):
                finding = Finding("endpoint", "accepted", identity, result.address, None, "SSH list")
                place = result.accepted if identity.function == "key-exchange" else result.also
                place += [finding] if finding not in place else []
    accepted = {f.identity for f in result.accepted}
    result.refused = [i for i in dict.fromkeys(ssh_identities(n)[0] for n in SSH_KEX) if i not in accepted]   # the list is complete
    return result
