"""Read a compiled program (Linux ELF or Windows PE) without running it.

What counts as a finding is a function that the program takes from a crypto library: the file itself lists it.
That proves the program can call it, not that it does. Known tables and algorithm names are only hints, because
a table says nothing about who uses it. Hints are shown, but they never become findings.
"""
import io
import re
import struct
from dataclasses import dataclass, field

from elftools.elf.dynamic import DynamicSegment
from elftools.elf.elffile import ELFFile

from .identity import Identity, group_identity, hash_identity, pqc_identity
from .image import OPENSSL_TEXT, Library, knows_ml_kem
from .model import Finding

MAX_PROGRAM = 200_000_000
MAX_NAMES = 200_000             # a damaged file can claim billions
GO_ML_KEM = (1, 24)             # Go 1.24 release notes: crypto/tls offers X25519MLKEM768
MAC = (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xfe\xed\xfa\xce")

LIBRARIES = [(re.compile(pattern, re.I), name) for pattern, name in (
    (r"lib(?:crypto|ssl)\.(?:so|dll)", "libcrypto (OpenSSL or LibreSSL)"),
    (r"lib(?:crypto|ssl)\.so\.([\d.]+)|lib(?:crypto|ssl)-(\d(?:_\d)?)(?:-x64|-arm64)?\.dll|(?:libeay32|ssleay32)()\.dll", "OpenSSL"),
    (r"libgcrypt(?:-\d+)?\.(?:so.*|dll)", "Libgcrypt"), (r"libgnutls(?:-\d+)?\.(?:so.*|dll)", "GnuTLS"),
    (r"lib(?:nettle|hogweed)(?:-\d+)?\.(?:so.*|dll)", "Nettle"), (r"libsodium(?:-\d+)?\.(?:so.*|dll)", "libsodium"),
    (r"(?:lib)?nss3\.(?:so.*|dll)", "NSS"), (r"(?:lib)?mbedcrypto\.(?:so.*|dll)", "Mbed TLS"), (r"(?:lib)?wolfssl\.(?:so.*|dll)", "wolfSSL"),
    (r"liboqs\.(?:so.*|dll)", "liboqs"), (r"(?:bcrypt|ncrypt)\.dll", "Windows CNG"))]

MODE = r"(ecb|cbc|ctr|gcm|ccm|xts|cfb|ofb)\d*"
KEM = {"ml_kem": "ML-KEM", "kyber": "Kyber", "hqc": "HQC", "bike": "BIKE"}
SIG = {"ml_dsa": "ML-DSA", "slh_dsa": "SLH-DSA", "dilithium": "Dilithium", "falcon": "Falcon", "sphincs": "SPHINCS+"}


def _one(family, params=None, scheme=None, function="key"):
    return lambda m: Identity(family, params, scheme, function)


# OpenSSL, Mbed TLS, libsodium and liboqs. Names that do not fix the algorithm, such as EVP_DigestInit, are left out.
FUNCTIONS = [(re.compile(pattern), identity) for pattern, identity in (
    (r"EVP_(md[245]|sha1|sha(?:224|256|384|512)|sha3_(?:224|256|384|512))", lambda m: hash_identity(m[1])),
    (r"(MD[245]|SHA(?:1|224|256|384|512))(?:_(?:Init|Update|Final))?", lambda m: hash_identity(m[1])),
    (r"mbedtls_(md[245]|sha1|sha256|sha512)(?:_(?:starts|update|finish))?(?:_ret)?", lambda m: hash_identity(m[1])),
    (r"EVP_aes_(128|192|256)_" + MODE, lambda m: Identity("AES", m[1], m[2].upper(), "cipher")),
    (r"EVP_des_ede3?_" + MODE, lambda m: Identity("3DES", None, m[1].upper(), "cipher")),
    (r"EVP_des_ede3?", _one("3DES", None, "ECB", "cipher")),
    (r"EVP_(des|rc2|bf)_" + MODE, lambda m: Identity({"des": "DES", "rc2": "RC2", "bf": "Blowfish"}[m[1]], None, m[2].upper(), "cipher")),
    (r"EVP_rc4(?:_40)?|RC4(?:_set_key)?", _one("RC4", function="cipher")),
    (r"EVP_chacha20_poly1305|crypto_aead_(?:x?chacha20poly1305)_\w+", _one("ChaCha20-Poly1305", function="cipher")),
    (r"EVP_chacha20", _one("ChaCha20", function="cipher")),
    (r"AES_(?:set_(?:en|de)crypt_key|encrypt|decrypt|\w+_encrypt)|mbedtls_aes_(?:setkey_enc|setkey_dec|crypt_\w+)", _one("AES", function="cipher")),
    (r"DES_ede[23]_\w+_encrypt|DES_ecb3_encrypt", _one("3DES", function="cipher")),
    (r"DES_(?:set_key\w*|encrypt\d|\w+_encrypt)", _one("DES", function="cipher")),
    (r"RSA_(?:sign|verify)|mbedtls_rsa_rsassa_pkcs1_v15_\w+", _one("RSA", None, "PKCS1v15", "signature")),
    (r"RSA_(?:verify|padding_add)_PKCS1_PSS(?:_mgf1)?|mbedtls_rsa_rsassa_pss_\w+", _one("RSA", None, "PSS", "signature")),
    (r"RSA_(?:public|private)_(?:en|de)crypt", _one("RSA", function="encryption")),
    (r"RSA_generate_key(?:_ex)?|EVP_RSA_gen|mbedtls_rsa_gen_key", _one("RSA")),
    (r"ECDSA_(?:do_)?(?:sign|verify)(?:_ex)?|mbedtls_ecdsa_(?:sign|verify|read|write)\w*", _one("ECDSA", function="signature")),
    (r"ECDH_compute_key|mbedtls_ecdh_(?:calc_secret|compute_shared)", _one("ECDH", function="key-exchange")),
    (r"DH_(?:compute_key(?:_padded)?|generate_key)", _one("DH", function="key-exchange")),
    (r"DSA_(?:do_)?(?:sign|verify)", _one("DSA", function="signature")),
    (r"HMAC|HMAC_(?:Init(?:_ex)?|Update|Final)", _one("HMAC", function="mac")),
    (r"PKCS5_PBKDF2_HMAC(?:_SHA1)?", _one("PBKDF2", function="key-derivation")), (r"EVP_PBE_scrypt", _one("scrypt", function="key-derivation")),
    (r"crypto_sign(?:_ed25519)?(?:_(?:detached|verify_detached|open|keypair|seed_keypair))?", _one("EdDSA", "Ed25519", None, "signature")),
    (r"crypto_(?:box(?:_(?:easy|open_easy|seal|seal_open|keypair|beforenm|detached|open_detached))?|kx_\w+_session_keys|scalarmult(?:_curve25519)?)",
     lambda m: group_identity("X25519")),
    (r"OQS_KEM_(ml_kem|kyber|hqc|bike)(?:_(\w+?))??_(?:keypair|encaps|decaps)", lambda m: pqc_identity(f"{KEM[m[1]]}-{m[2]}" if m[2] else KEM[m[1]])),
    (r"OQS_SIG_(ml_dsa|slh_dsa|dilithium|falcon|sphincs)(?:_(\w+?))??_(?:keypair|sign|verify)",
     lambda m: pqc_identity(f"{SIG[m[1]]}-{m[2]}" if m[2] else SIG[m[1]])))]

TABLES = {"AES": [bytes.fromhex("637c777bf26b6fc53001672bfed7ab76"), bytes.fromhex("52096ad53036a538bf40a39e81f3d7fb")],
          "MD5": [struct.pack("<4I", 0xD76AA478, 0xE8C7B756, 0x242070DB, 0xC1BDCEEE)],
          "SHA-256": [struct.pack(o + "4I", 0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5) for o in "<>"],
          "SHA-512": [struct.pack(o + "2Q", 0x428A2F98D728AE22, 0x7137449123EF65CD) for o in "<>"]}
CNG_NAMES = ("RSA", "RSA_SIGN", "DSA", "DH", "ECDSA", "ECDSA_P256", "ECDSA_P384", "ECDSA_P521", "ECDH", "ECDH_P256", "ECDH_P384", "ECDH_P521",
             "AES", "DES", "3DES", "RC2", "RC4", "MD2", "MD4", "MD5", "SHA1", "SHA256", "SHA384", "SHA512", "ML-KEM", "ML-DSA", "SLH-DSA")
CNG = re.compile(b"(?<![A-Z0-9_-]\0)(" + b"|".join(re.escape(n.encode("utf-16-le")) for n in sorted(CNG_NAMES, key=len, reverse=True)) + b")\0\0")
GO_MAGIC = b"\xff Go buildinf:"
GO_MODULES = re.compile(r"^dep\t(golang\.org/x/crypto|github\.com/cloudflare/circl|filippo\.io/[\w./-]+)\tv([\d.]+)", re.M)


@dataclass
class Program:
    file: str
    format: str = ""
    libraries: list = field(default_factory=list)
    findings: list = field(default_factory=list)
    hints: list = field(default_factory=list)
    gaps: list = field(default_factory=list)


def is_program(data):
    """The first few hundred bytes are enough, except for a Windows program with a long DOS part."""
    if data[:4] == b"\x7fELF" or data[:4] in MAC:
        return True
    return data[:2] == b"MZ" and len(data) >= 64 and data[(at := struct.unpack_from("<I", data, 60)[0]):at + 4] == b"PE\0\0"


def read_file(path, shown):
    """None if this is no compiled program."""
    with open(path, "rb") as file:
        head = file.read(4096)
        if not is_program(head):
            return None
        if path.stat().st_size > MAX_PROGRAM:
            return Program(shown, gaps=[f"{shown}: this program is too large to read"])
        return read_program(head + file.read(), shown)


def _elf(data):
    """(libraries, functions taken from them)"""
    elf = ELFFile(io.BytesIO(data))
    libraries, functions = [], []
    for segment in elf.iter_segments():
        if not isinstance(segment, DynamicSegment):
            continue
        libraries = [t.needed for _, t in zip(range(MAX_NAMES), segment.iter_tags("DT_NEEDED"))]
        table = elf.get_section_by_name(".dynsym") or segment       # a stripped program may have no section names
        for _, s in zip(range(MAX_NAMES), table.iter_symbols()):
            if s.name and s["st_shndx"] == "SHN_UNDEF":
                functions.append(s.name)
    return libraries, functions


def _pe(data):
    at = struct.unpack_from("<I", data, 60)[0]
    if data[at:at + 4] != b"PE\0\0":
        raise ValueError("no PE header")
    count, size = struct.unpack_from("<H", data, at + 6)[0], struct.unpack_from("<H", data, at + 20)[0]
    wide = {0x10B: False, 0x20B: True}[struct.unpack_from("<H", data, at + 24)[0]]
    tables = at + 24 + (112 if wide else 96)
    directories = [struct.unpack_from("<II", data, tables + 8 * n) for n in range(min(16, struct.unpack_from("<I", data, tables - 4)[0]))]
    directories += [(0, 0)] * (16 - len(directories))
    sections = [struct.unpack_from("<IIII", data, at + 24 + size + 40 * n + 8) for n in range(count)]
    base = struct.unpack_from("<Q" if wide else "<I", data, at + 24 + (24 if wide else 28))[0]

    def place(address):
        for length, start, stored, offset in sections:
            if start <= address < start + max(length, stored):
                return offset + address - start
        raise ValueError("an address outside the file")

    def text(address):
        start = place(address)
        return data[start:data.index(b"\0", start, start + 4096)].decode("latin-1")

    libraries, functions = [], []
    for directory, row, name_at, names_at in ((1, 20, 12, 0), (13, 32, 4, 16)):
        if not directories[directory][0]:
            continue
        start = place(directories[directory][0])
        for n in range(4096):
            fields = struct.unpack_from(f"<{row // 4}I", data, start + n * row)
            if not fields[name_at // 4]:
                break
            old = base if directory == 13 and not fields[0] & 1 else 0         # very old delay tables hold full addresses
            libraries.append(text(fields[name_at // 4] - old))
            names = fields[names_at // 4] or fields[4]
            thunk, step = place(names - old), 8 if wide else 4
            for _ in range(MAX_NAMES):
                value = struct.unpack_from("<Q" if wide else "<I", data, thunk)[0]
                thunk += step
                if not value:
                    break
                if not value >> (63 if wide else 31):           # otherwise it is taken by number and has no name here
                    functions.append(text((value & 0x7FFFFFFF) - old + 2))
    return libraries, functions, bool(directories[14][0])


def _number(data, at):
    """A Go length: seven bits per byte."""
    value = shift = 0
    while shift < 35:
        value, more = value | (data[at] & 127) << shift, data[at] & 128
        at, shift = at + 1, shift + 7
        if not more:
            break
    return value, at


def _go(data):
    """[(name, version, post-quantum)] for a program built by Go 1.18 or later, otherwise []."""
    at = -1
    while (at := data.find(GO_MAGIC, at + 1)) >= 0:
        if at % 16 == 0 and len(data) > at + 33 and data[at + 15] & 2:
            break
    if at < 0:
        return []
    size, start = _number(data, at + 32)
    version = re.search(rb"go(\d+\.\d+(?:\.\d+)?)", data[start:start + size])
    if not version:
        return []
    length, modules = _number(data, start + size)
    version = version[1].decode()
    return [("Go standard library", version, tuple(map(int, version.split(".")))[:2] >= GO_ML_KEM)] + [
        (name, v.rstrip("."), None) for name, v in GO_MODULES.findall(data[modules:modules + length].decode("utf-8", "replace"))]


def _libraries(names, data):
    """{name: (version, post-quantum)}. The number in a file name such as libcrypto.so.3 is only part of the version."""
    found = {}
    for file in names:
        for pattern, name in LIBRARIES:
            if m := pattern.fullmatch(file):
                version = next((g for g in m.groups() if g), "").replace("_", ".") if m.groups() else ""
                version = {"10": "1.0", "1.0.0": "1.0", "1.0.2": "1.0"}.get(version, version)        # Red Hat and Debian names for 1.0
                known = knows_ml_kem(name, version) if "." in version else None
                found[name] = (version, known)
    if "OpenSSL" not in found and (m := OPENSSL_TEXT.search(data)):        # built into the program
        version = m[1].decode()
        found["OpenSSL"] = (version, knows_ml_kem("OpenSSL", version))
    return [(n, *v) for n, v in found.items()]


def _hints(names, data):
    found = {n: "its table of constants is in the file" for n, tables in TABLES.items() if any(t in data for t in tables)}
    if any(re.fullmatch(r"(?:bcrypt|ncrypt)\.dll", n, re.I) for n in names):
        found |= {m.decode("utf-16-le"): "the file holds this name, and Windows CNG picks algorithms by name" for m in CNG.findall(data)}
    return [{"name": n, "why": found[n]} for n in sorted(found)]


def read_program(data, shown):
    program = Program(shown)
    if data[:4] in MAC:
        program.format = "Mach-O"
        program.gaps.append(f"{shown}: macOS programs are not read")
        return program
    program.format, dotnet = "ELF" if data[:4] == b"\x7fELF" else "PE", False
    try:
        if program.format == "ELF":
            names, functions = _elf(data)
        else:
            names, functions, dotnet = _pe(data)
        libraries = _libraries(names, data) + _go(data)
    except Exception as error:          # a damaged file can make a reader fail in any way, and it must never stop the scan
        program.gaps.append(f"{shown}: this program is damaged or packed and could not be read ({type(error).__name__})")
        return program
    program.libraries = [Library(n, v, shown, None, known) for n, v, known in libraries]
    seen = {}
    for function in functions:
        for pattern, identity in FUNCTIONS:
            if m := pattern.fullmatch(function.partition("@")[0]):
                seen.setdefault(identity(m), function)
                break
    program.findings = [Finding("binary", "imported", i, shown, symbol=f) for i, f in seen.items()]
    program.hints = _hints(names, data)
    if program.hints:
        program.gaps.append(f"{shown}: the file also holds tables or names of {', '.join(h['name'] for h in program.hints)}. That is a hint only, so it is not counted")
    if dotnet:
        program.gaps.append(f"{shown}: this is a .NET program, and the .NET classes it uses are not read")
    return program
