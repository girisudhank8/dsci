"""Public facts from a certificate file. Private keys are never parsed or kept."""
import re
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa

from .identity import Identity, curve, unresolved


@dataclass(frozen=True)
class Certificate:
    file: str
    subject: str
    issuer: str
    serial: str
    not_before: datetime
    not_after: datetime
    key_identity: Identity
    signature_identity: Identity
    signature_hash: str | None
    fingerprint: str
    self_signed: bool
    holds_private_key: bool


def _key(cert):
    try:
        key = cert.public_key()
    except (UnsupportedAlgorithm, ValueError):
        return unresolved("key", f"OID {cert.signature_algorithm_oid.dotted_string}")
    if isinstance(key, rsa.RSAPublicKey):
        return Identity("RSA", str(key.key_size), None, "key")
    if isinstance(key, ec.EllipticCurvePublicKey):
        return Identity("EC", curve(key.curve.name) or key.curve.name, None, "key")
    if isinstance(key, ed25519.Ed25519PublicKey):
        return Identity("EdDSA", "Ed25519", None, "key")
    return unresolved("key", key.__class__.__name__)


def _signature(cert, key, self_signed):
    try:
        how = cert.signature_algorithm_parameters
    except (UnsupportedAlgorithm, ValueError):
        how = None
    if isinstance(how, (padding.PKCS1v15, padding.PSS)):    # an RSA signature is as long as the signer's key
        return Identity("RSA", str(len(cert.signature) * 8), how.__class__.__name__, "signature")
    if isinstance(how, ec.ECDSA):
        return Identity("ECDSA", key.params if self_signed else None, None, "signature")
    if cert.signature_algorithm_oid == x509.SignatureAlgorithmOID.ED25519:
        return Identity("EdDSA", "Ed25519", None, "signature")
    return unresolved("signature", f"OID {cert.signature_algorithm_oid.dotted_string}")


def read_certificate(path, shown):
    """The first certificate in a PEM file, or None."""
    try:
        text = Path(path).read_text(encoding="ascii", errors="replace")
        block = re.search(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", text, re.S)
        cert = x509.load_pem_x509_certificate(block.group().encode())
    except (OSError, ValueError, AttributeError):
        return None
    return public_facts(cert, shown, "PRIVATE KEY-----" in text)


def public_facts(cert, shown, holds_private_key=False):
    key, self_signed = _key(cert), cert.subject == cert.issuer
    used = cert.signature_hash_algorithm
    return Certificate(shown, cert.subject.rfc4514_string(), cert.issuer.rfc4514_string(), format(cert.serial_number, "x"),
                       cert.not_valid_before_utc, cert.not_valid_after_utc, key, _signature(cert, key, self_signed),
                       used.name if used else None, cert.fingerprint(hashes.SHA256()).hex(), self_signed,
                       holds_private_key)
