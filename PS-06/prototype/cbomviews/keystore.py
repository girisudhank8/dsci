"""List what a JKS or PKCS#12 keystore holds. Private keys are never unlocked, parsed or kept.

Both formats put the locked private key next to its certificate, and the
certificate alone tells the key's type and size. So this reads certificates and
the names of the algorithms that protect the file, and steps over every key:

    JKS       certificates are in the clear, so no password is needed
    PKCS#12   certificates are usually locked too; with a password only they are unlocked
"""
import hashlib
import struct
from dataclasses import dataclass, field
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from .certs import Certificate, public_facts
from .identity import Identity, unresolved

NAMES = (".jks", ".jceks", ".keystore", ".truststore", ".p12", ".pfx", ".pkcs12")
MAX_BYTES, MAX_ENTRIES, MAX_ROUNDS = 20_000_000, 10_000, 10_000_000
DATA, LOCKED = "1.2.840.113549.1.7.1", "1.2.840.113549.1.7.6"
BAG = "1.2.840.113549.1.12.10.1."
PLAIN_KEY, LOCKED_KEY, CERT, SECRET, NESTED = (BAG + n for n in "12356")
NAME, KEY_ID = "1.2.840.113549.1.9.20", "1.2.840.113549.1.9.21"
PBES2, PBKDF2 = "1.2.840.113549.1.5.13", "1.2.840.113549.1.5.12"
AES = {"2.16.840.1.101.3.4.1.2": 128, "2.16.840.1.101.3.4.1.22": 192, "2.16.840.1.101.3.4.1.42": 256}
PRF = {"1.2.840.113549.2.7": "sha1", "1.2.840.113549.2.8": "sha224", "1.2.840.113549.2.9": "sha256",
       "1.2.840.113549.2.10": "sha384", "1.2.840.113549.2.11": "sha512"}
OLD = {"1": ("RC4", "128"), "2": ("RC4", "40"), "3": ("3DES", None), "4": ("3DES", None), "5": ("RC2", "128"), "6": ("RC2", "40")}
JKS_LOCK = Identity("SHA-1", None, "password protection", "key-derivation")     # Sun's own method, from before PKCS#12 was usual


@dataclass(frozen=True)
class Entry:
    alias: str
    kind: str                               # private key | trusted certificate | secret key
    certificate: Certificate | None = None


@dataclass
class Keystore:
    file: str
    format: str = "unknown"
    entries: list = field(default_factory=list)
    protection: list = field(default_factory=list)      # identities that lock the file
    gaps: list = field(default_factory=list)


class _Broken(Exception):
    pass


def read_keystore(path, shown, password=None, data=None):
    store = Keystore(shown)
    try:
        data = Path(path).read_bytes() if data is None else data
        if len(data) > MAX_BYTES:
            raise _Broken
        if data[:4] in (b"\xfe\xed\xfe\xed", b"\xce\xce\xce\xce"):
            _jks(data, store)
        else:
            _pkcs12(data, store, password)
    except (OSError, _Broken, ValueError, IndexError, struct.error, UnicodeDecodeError):
        return Keystore(shown, gaps=[f"{shown}: this keystore could not be read"])
    store.protection = list(dict.fromkeys(store.protection))
    return store


def _facts(der, shown, alias):
    return public_facts(x509.load_der_x509_certificate(der), f"{shown}#{alias}")


# --- JKS: a count, then entries one after another (sun.security.provider.JavaKeyStore) ---

def _jks(data, store):
    at, jceks = 4, data[0] == 0xCE
    store.format = "JCEKS" if jceks else "JKS"

    def take(n):
        nonlocal at
        if n < 0 or at + n > len(data) - 20:            # the last 20 bytes are a digest
            raise _Broken
        at += n
        return data[at - n:at]

    number = lambda: struct.unpack(">I", take(4))[0]
    text = lambda: take(struct.unpack(">H", take(2))[0]).decode("utf-8")

    def certificate(alias):
        if version == 2:
            text()                                      # "X.509"
        return _facts(take(number()), store.file, alias)

    version, count = number(), number()
    if version not in (1, 2) or count > MAX_ENTRIES:
        raise _Broken
    for i in range(count):
        kind, alias = number(), text()
        take(8)                                         # when it was made
        if kind == 1:
            take(number())                              # the locked private key: stepped over
            chain = [certificate(alias) for _ in range(number())]
            store.entries.append(Entry(alias, "private key", chain[0] if chain else None))
            store.protection.append(Identity("3DES", None, "CBC", "cipher") if jceks else JKS_LOCK)
        elif kind == 2:
            store.entries.append(Entry(alias, "trusted certificate", certificate(alias)))
        elif kind == 3 and jceks:                       # its length is not written down, so what follows cannot be found
            store.entries.append(Entry(alias, "secret key"))
            if count - i - 1:
                store.gaps.append(f"{store.file}: {count - i - 1} more entries after the secret key {alias} could not be read")
            return
        else:
            raise _Broken


# --- PKCS#12: nested DER (RFC 7292) ---

def _read(data, at=0):
    """(tag, content, position after it)"""
    tag, first = data[at], data[at + 1]
    at += 2
    if first & 0x80:
        n = first & 0x7F
        if not 0 < n < 5:                               # 0 means "no length given", which DER does not allow
            raise _Broken
        first, at = int.from_bytes(data[at:at + n], "big"), at + n
    if at + first > len(data):
        raise _Broken
    return tag, data[at:at + first], at + first


def _parts(data):
    found, at = [], 0
    while at < len(data):
        tag, content, at = _read(data, at)
        found.append((tag, content))
    return found


def _oid(content):
    value, numbers = 0, []
    for b in content:
        value = value << 7 | b & 0x7F
        if not b & 0x80:
            numbers.append(value)
            value = 0
    top = min(numbers[0] // 40, 2)
    return ".".join(map(str, [top, numbers[0] - 40 * top] + numbers[1:]))


def _pkcs12(data, store, password):
    tag, content, _ = _read(data)
    outer = _parts(content)
    if tag != 0x30 or outer[0] != (0x02, b"\x03"):
        raise _Broken
    store.format = "PKCS#12"
    kind, body = _parts(outer[1][1])
    if _oid(kind[1]) != DATA:
        raise _Broken
    keys, certificates = [], []                         # (key id, alias), (key id, alias, der)
    for _, safe in _parts(_read(_read(body[1])[1])[1]):
        kind, body = _parts(safe)
        if _oid(kind[1]) == DATA:
            _bags(_read(_read(body[1])[1])[1], store, keys, certificates)
        elif _oid(kind[1]) == LOCKED:
            opened = _unlock(_parts(_read(body[1])[1])[1][1], store, password)
            if opened is not None:
                _bags(_read(opened)[1], store, keys, certificates)
    own = {k: n for k, n in keys if k}
    if len(keys) == 1 and len(certificates) == 1:       # some tools leave the key id out
        certificates = [(keys[0][0], *certificates[0][1:])]
        own = {keys[0][0]: keys[0][1]}
    for key_id, alias in keys:
        match = next((c for c in certificates if c[0] == key_id and key_id in own), None)
        name = alias or match and match[1] or "no name"
        store.entries.append(Entry(name, "private key", _facts(match[2], store.file, name) if match else None))
    for n, (key_id, alias, der) in enumerate(certificates, 1):
        if key_id not in own:
            store.entries.append(Entry(alias or f"certificate {n}", "trusted certificate", _facts(der, store.file, alias or f"certificate {n}")))


def _bags(content, store, keys, certificates, depth=0):
    for _, bag in _parts(content):
        parts = _parts(bag)
        kind, value = _oid(parts[0][1]), parts[1][1]
        alias, key_id = None, None
        for _, attribute in _parts(parts[2][1]) if len(parts) > 2 else []:
            name, values = _parts(attribute)
            if _oid(name[1]) == NAME:
                alias = _read(values[1])[1].decode("utf-16-be")
            elif _oid(name[1]) == KEY_ID:
                key_id = _read(values[1])[1]
        if kind == LOCKED_KEY:
            _lock(_parts(_read(value)[1])[0][1], store)         # only the name of the method; the key after it is not touched
            keys.append((key_id, alias))
        elif kind == PLAIN_KEY:
            keys.append((key_id, alias))
            store.gaps.append(f"{store.file}: the private key {alias or 'without a name'} is stored without any protection (not read)")
        elif kind == CERT:
            certificates.append((key_id, alias, _certificate(value)))
        elif kind == SECRET:
            store.entries.append(Entry(alias or "no name", "secret key"))
        elif kind == NESTED and depth < 5:
            _bags(_read(value)[1], store, keys, certificates, depth + 1)


def _certificate(value):
    """CertBag: a type, then the certificate inside two wrappers."""
    return _read(_parts(_read(value)[1])[1][1])[1]


def _lock(method, store):
    """Name the algorithms of an AlgorithmIdentifier. Returns what is needed to unlock it, or None if it is an old one."""
    parts = _parts(method)
    oid = _oid(parts[0][1])
    if oid != PBES2:
        family, size = OLD.get(oid.rpartition(".")[2], (None, None)) if oid.startswith("1.2.840.113549.1.12.1.") else (None, None)
        scheme = None if family == "RC4" else "CBC"
        store.protection.append(Identity(family, size, scheme, "cipher") if family else unresolved("cipher", f"OID {oid}"))
        return None
    derive, cipher = (_parts(p[1]) for p in _parts(parts[1][1]))
    size = AES.get(_oid(cipher[0][1]))
    store.protection.append(Identity("AES", str(size), "CBC", "cipher") if size else unresolved("cipher", f"OID {_oid(cipher[0][1])}"))
    if _oid(derive[0][1]) != PBKDF2:
        store.protection.append(unresolved("key-derivation", f"OID {_oid(derive[0][1])}"))
        return None
    settings = _parts(derive[1][1])
    prf = next((PRF.get(_oid(_parts(c)[0][1])) for t, c in settings if t == 0x30), "sha1")
    store.protection.append(Identity("PBKDF2", prf.upper() if prf else None, None, "key-derivation"))
    rounds = int.from_bytes(settings[1][1], "big")
    return (prf, settings[0][1], rounds, size // 8, cipher[1][1]) if size and prf and 0 < rounds <= MAX_ROUNDS else None


def _unlock(info, store, password):
    """Open the part with the certificates. Keys inside it keep their own lock, and stay locked."""
    _, method, locked = _parts(info)[:3]
    before = len(store.protection)
    how = _lock(method[1], store)
    if how is None:
        names = ", ".join(i.family for i in store.protection[before:])
        store.gaps.append(f"{store.file}: its certificates are locked with {names}, which this prototype does not open")
        return None
    if password is None:
        store.gaps.append(f"{store.file}: its certificates need a password, so the key types are not known")
        return None
    prf, salt, rounds, size, iv = how
    key = hashlib.pbkdf2_hmac(prf, password.encode(), salt, rounds, size)
    step = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    text = step.update(locked[1]) + step.finalize()
    if text and 0 < text[-1] <= 16 and text.endswith(text[-1:] * text[-1]) and text[:1] == b"\x30":
        return text[:-text[-1]]
    store.gaps.append(f"{store.file}: the password does not open its certificates")
    return None
