"""TEAM-OWNED CORE (PS-06: "cross-source normalisation").

One algorithm has many names. This module turns every name into one Identity,
so findings from code, configuration and endpoints can be compared.
"""
import re
from dataclasses import dataclass

QUANTUM_VULNERABLE = {"RSA", "EC", "ECDH", "ECDSA", "EdDSA", "DH", "DSA"}   # broken by Shor's algorithm
BROKEN_TODAY = {"MD2", "MD4", "MD5", "SHA-1", "DES", "3DES", "RC4", "RC2"}
FACTORING_FAMILIES = {"RSA", "DH", "DSA"}


@dataclass(frozen=True)
class Identity:
    family: str                 # RSA, ECDH, MD5, X25519MLKEM768 ...
    params: str | None          # key size or curve; None means "not known"
    scheme: str | None          # padding or cipher mode
    function: str               # signature, encryption, key-exchange, hash, cipher, key

    @property
    def name(self):
        head = f"{self.family}-{self.params}" if self.params else self.family
        return " ".join(p for p in (head, self.scheme, self.function) if p)

    @property
    def resolved(self):
        return not self.family.startswith("unresolved")

    @property
    def quantum_vulnerable(self):
        return None if not self.resolved else self.family in QUANTUM_VULNERABLE

    @property
    def post_quantum(self):
        return "MLKEM" in self.family or "Kyber" in self.family or self.family in PQC

    @property
    def pre_standard(self):
        """Post-quantum, but a draft or a candidate and not a finished standard."""
        return "Kyber" in self.family or PQC.get(self.family, ("", True))[1] is False

    @property
    def classically_broken(self):
        if self.family in BROKEN_TODAY or self.scheme == "ECB":
            return True
        size = self.params or ""
        return self.family in FACTORING_FAMILIES and size.isdigit() and int(size) < 2048


# Post-quantum families: what they do, and whether the standard is finished.
# The list started from our Qubit-Guard registry. Drafts are kept apart, because
# Kyber and ML-KEM (or Dilithium and ML-DSA) do not work with each other.
PQC = {
    "ML-KEM": ("key-exchange", True),       # FIPS 203
    "ML-DSA": ("signature", True),          # FIPS 204
    "SLH-DSA": ("signature", True),         # FIPS 205
    "XMSS": ("signature", True),            # SP 800-208, for firmware: must never reuse a state
    "LMS": ("signature", True),             # SP 800-208, same
    "Kyber": ("key-exchange", False),       # draft of ML-KEM
    "Dilithium": ("signature", False),      # draft of ML-DSA
    "SPHINCS+": ("signature", False),       # draft of SLH-DSA
    "Falcon": ("signature", False),         # draft of FN-DSA
    "FN-DSA": ("signature", False),
    "HQC": ("key-exchange", False),
    "BIKE": ("key-exchange", False),
}


def pqc_identity(name):
    """Identity of a post-quantum algorithm name, or None if it is something else."""
    for family, (function, _) in PQC.items():
        m = re.fullmatch(re.escape(family) + r"(?:[-_ ]?(\d.*)|[-_ ](.+))?", name.strip(), re.I)
        if m:
            params = m[1] or m[2]
            if family == "ML-KEM":          # the same name that a TLS group gets
                return Identity(f"MLKEM{params or ''}", None, None, function)
            return Identity(family, params, None, function)
    return None


def unresolved(function, what="chosen at run time"):
    return Identity(f"unresolved({what})", None, None, function)


CURVES = {
    "p256": "P-256", "prime256v1": "P-256", "secp256r1": "P-256",
    "p384": "P-384", "secp384r1": "P-384",
    "p521": "P-521", "secp521r1": "P-521",
    "x25519": "X25519", "x448": "X448", "secp256k1": "secp256k1",
}
PQ_GROUPS = {n.lower(): n for n in (
    "X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "MLKEM512", "MLKEM768", "MLKEM1024",
    "X25519Kyber768Draft00")}


PQ_GROUPS["x25519kyber768"] = "X25519Kyber768Draft00"      # the name OQS builds of nginx used


def curve(name):
    return CURVES.get(re.sub(r"[-_ ]", "", name).lower())


def group_identity(name):
    """Identity of a TLS key-exchange group, whatever it is called."""
    key = re.sub(r"[-_ ]", "", name).lower()
    if key in PQ_GROUPS:
        return Identity(PQ_GROUPS[key], None, None, "key-exchange")
    if key in CURVES:
        return Identity("ECDH", CURVES[key], None, "key-exchange")
    if key.startswith("ffdhe") and key[5:].isdigit():
        return Identity("DH", key[5:], None, "key-exchange")
    return unresolved("key-exchange", name)


def group_name(identity):
    """The name OpenSSL accepts for this group, or None if we cannot name it."""
    if not identity.resolved:
        return None
    return {"ECDH": identity.params, "DH": identity.params and f"ffdhe{identity.params}"}.get(identity.family, identity.family)


def parse_group_list(text):
    """Split an OpenSSL group list. ':' and '/' separate; '*', '?' and '-' are prefixes."""
    parts = (p.strip().lstrip("*?-") for p in re.split(r"[:/]", text.strip().strip("\"'")))
    return [p for p in parts if p]


HASHES = {"md2": "MD2", "md4": "MD4", "md5": "MD5", "sha": "SHA-1", "sha1": "SHA-1", "sha224": "SHA-224", "sha256": "SHA-256", "sha384": "SHA-384",
          "sha512": "SHA-512",
          "sha512/224": "SHA-512/224", "sha512/256": "SHA-512/256", "sha3224": "SHA3-224", "sha3256": "SHA3-256", "sha3384": "SHA3-384", "sha3512": "SHA3-512",
          "blake2b": "BLAKE2b", "blake2s": "BLAKE2s"}


def hash_identity(name):
    family = HASHES.get(re.sub(r"[-_ ]", "", name).lower())
    return Identity(family, None, None, "hash") if family else unresolved("hash", name)


JWT = {"RS": ("RSA", "PKCS1v15", "signature"), "PS": ("RSA", "PSS", "signature"),
       "ES": ("ECDSA", None, "signature"), "HS": ("HMAC", None, "mac")}
JWT_CURVE = {"ES256": "P-256", "ES384": "P-384", "ES512": "P-521"}


def jwt_identity(alg, key_params=None):
    if alg == "EdDSA":
        return Identity("EdDSA", key_params, None, "signature")
    if alg[:2] not in JWT:
        return unresolved("signature", alg)
    family, scheme, function = JWT[alg[:2]]
    params = JWT_CURVE.get(alg) or (f"SHA{alg[2:]}" if family == "HMAC" else key_params)
    return Identity(family, params, scheme, function)


# --- Java names: one text such as "RSA/ECB/PKCS1Padding" carries everything ---

JAVA_CIPHERS = {"aes": "AES", "des": "DES", "desede": "3DES", "tripledes": "3DES", "rc2": "RC2", "rc4": "RC4",
                "arcfour": "RC4", "blowfish": "Blowfish", "chacha20": "ChaCha20", "chacha20-poly1305": "ChaCha20-Poly1305"}
STREAM = {"RC4", "ChaCha20", "ChaCha20-Poly1305"}


def java_family(name):
    """"AES_256" or "RC2_40" -> (family, size)."""
    base, _, size = name.lower().partition("_")
    return JAVA_CIPHERS.get(base), size or None


def jca_cipher(name):
    if password_based := re.fullmatch(r"PBEWith.+And(\w+)", name, re.I):
        family, size = java_family(password_based[1])
        return Identity(family, size, None, "cipher") if family else unresolved("cipher", name)
    base, _, rest = name.partition("/")
    mode, _, padding = rest.partition("/")
    if base.upper() == "RSA":
        scheme = "OAEP" if padding.upper().startswith("OAEP") else {"NOPADDING": "no padding"}.get(padding.upper(), "PKCS1v15")
        return Identity("RSA", None, scheme, "encryption")
    family, size = java_family(base)
    if not family:
        return unresolved("cipher", name)
    # Java uses ECB when only the algorithm is named.
    return Identity(family, size, None if family in STREAM else mode.upper() or "ECB", "cipher")


def jca_signature(name):
    """Return (signature identity, hash identity or None)."""
    if post_quantum := pqc_identity(name):
        return post_quantum, None
    if name.lower() in ("ed25519", "ed448", "eddsa"):
        return Identity("EdDSA", {"ed25519": "Ed25519", "ed448": "Ed448"}.get(name.lower()), None, "signature"), None
    if name.upper() == "RSASSA-PSS":
        return Identity("RSA", None, "PSS", "signature"), None
    m = re.fullmatch(r"(.+)with(RSA|ECDSA|DSA)(/PSS|andMGF1)?(inP1363Format)?", name, re.I)
    if not m:
        return unresolved("signature", name), None
    family, digest = m[2].upper(), hash_identity(m[1])
    scheme = None if family != "RSA" else "PSS" if m[3] else "PKCS1v15"
    return Identity(family, None, scheme, "signature"), digest if digest.resolved else None
