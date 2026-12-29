import pytest

from cbomviews.identity import (Identity, group_identity, hash_identity, jca_cipher, jca_signature, parse_group_list,
                                pqc_identity)


@pytest.mark.parametrize("alias", ["prime256v1", "secp256r1", "P-256", "SECP256R1", "p256"])
def test_curve_aliases_become_one_identity(alias):
    assert group_identity(alias) == Identity("ECDH", "P-256", None, "key-exchange")


@pytest.mark.parametrize("name", ["X25519MLKEM768", "x25519mlkem768", "SecP256r1MLKEM768", "MLKEM768"])
def test_post_quantum_groups_are_not_quantum_vulnerable(name):
    assert group_identity(name).quantum_vulnerable is False


@pytest.mark.parametrize("name", ["X25519", "secp384r1", "ffdhe2048"])
def test_classical_groups_are_quantum_vulnerable(name):
    assert group_identity(name).quantum_vulnerable is True


def test_unknown_group_is_kept_and_marked_unresolved():
    unknown = group_identity("somethingNew42")
    assert unknown.resolved is False
    assert unknown.quantum_vulnerable is None
    assert "somethingNew42" in unknown.name


def test_openssl_group_list_syntax():
    # OpenSSL 3.5 allows tuples ("/"), key-share marks ("*") and ignore-if-unknown ("?").
    assert parse_group_list('"*X25519MLKEM768 / ?X25519:prime256v1"') == ["X25519MLKEM768", "X25519", "prime256v1"]


def test_name_shows_size_scheme_and_function():
    assert Identity("RSA", "2048", "PKCS1v15", "signature").name == "RSA-2048 PKCS1v15 signature"


@pytest.mark.parametrize("identity,broken", [
    (Identity("MD5", None, None, "hash"), True),
    (Identity("3DES", None, None, "cipher"), True),
    (Identity("RSA", "1024", "PSS", "signature"), True),
    (Identity("RSA", "2048", "PSS", "signature"), False),
    (Identity("SHA-256", None, None, "hash"), False),
    (Identity("RSA", None, "PSS", "signature"), False),
])
def test_classically_broken(identity, broken):
    assert identity.classically_broken is broken


# --- Java names ---

@pytest.mark.parametrize("name,expected", [
    ("AES", Identity("AES", None, "ECB", "cipher")),                         # Java's default mode, checked on JDK 26
    ("AES/GCM/NoPadding", Identity("AES", None, "GCM", "cipher")),
    ("AES_256/GCM/NoPadding", Identity("AES", "256", "GCM", "cipher")),
    ("DESede/CBC/PKCS5Padding", Identity("3DES", None, "CBC", "cipher")),
    ("ARCFOUR", Identity("RC4", None, None, "cipher")),
    ("ChaCha20-Poly1305", Identity("ChaCha20-Poly1305", None, None, "cipher")),
    ("RSA", Identity("RSA", None, "PKCS1v15", "encryption")),                # also checked on JDK 26
    ("RSA/ECB/PKCS1Padding", Identity("RSA", None, "PKCS1v15", "encryption")),
    ("rsa/ecb/oaepwithsha-256andmgf1padding", Identity("RSA", None, "OAEP", "encryption")),
    ("PBEWithMD5AndDES", Identity("DES", None, None, "cipher")),
    ("PBEWithHmacSHA256AndAES_128", Identity("AES", "128", None, "cipher")),
])
def test_java_cipher_names(name, expected):
    assert jca_cipher(name) == expected


@pytest.mark.parametrize("name,expected,digest", [
    ("SHA256withRSA", Identity("RSA", None, "PKCS1v15", "signature"), "SHA-256"),
    ("sha1WITHrsa", Identity("RSA", None, "PKCS1v15", "signature"), "SHA-1"),
    ("SHA256withRSA/PSS", Identity("RSA", None, "PSS", "signature"), "SHA-256"),
    ("SHA256withRSAandMGF1", Identity("RSA", None, "PSS", "signature"), "SHA-256"),
    ("RSASSA-PSS", Identity("RSA", None, "PSS", "signature"), None),
    ("NONEwithRSA", Identity("RSA", None, "PKCS1v15", "signature"), None),
    ("SHA3-512withECDSA", Identity("ECDSA", None, None, "signature"), "SHA3-512"),
    ("SHA1withDSA", Identity("DSA", None, None, "signature"), "SHA-1"),
    ("SHA256withECDSAinP1363Format", Identity("ECDSA", None, None, "signature"), "SHA-256"),
    ("Ed25519", Identity("EdDSA", "Ed25519", None, "signature"), None),
    ("ML-DSA-87", Identity("ML-DSA", "87", None, "signature"), None),
])
def test_java_signature_names(name, expected, digest):
    signature, hashed = jca_signature(name)
    assert signature == expected
    assert (hashed.family if hashed else None) == digest


def test_unknown_java_names_are_kept_and_marked_unresolved():
    assert not jca_cipher("Vendor/XYZ").resolved
    assert not jca_signature("VendorSign")[0].resolved


@pytest.mark.parametrize("name,family", [("SHA", "SHA-1"), ("sha-512/256", "SHA-512/256"), ("MD2", "MD2")])
def test_more_hash_names(name, family):
    assert hash_identity(name).family == family


def test_a_bare_elliptic_curve_key_is_quantum_vulnerable():
    assert Identity("EC", "P-256", None, "key").quantum_vulnerable is True


# --- post-quantum names, with the drafts kept apart from the final standards ---

@pytest.mark.parametrize("name,shown,pre_standard", [
    ("ML-KEM-768", "MLKEM768 key-exchange", False),
    ("Kyber768", "Kyber-768 key-exchange", True),
    ("ML-DSA-65", "ML-DSA-65 signature", False),
    ("Dilithium3", "Dilithium-3 signature", True),
    ("SLH-DSA-SHA2-128s", "SLH-DSA-SHA2-128s signature", False),
    ("SPHINCS+-SHA2-128f-simple", "SPHINCS+-SHA2-128f-simple signature", True),
    ("Falcon-512", "Falcon-512 signature", True),
    ("HQC-128", "HQC-128 key-exchange", True),
    ("BIKE-L1", "BIKE-L1 key-exchange", True),
    ("LMS", "LMS signature", False),
    ("XMSS-SHA2_10_256", "XMSS-SHA2_10_256 signature", False),
])
def test_post_quantum_names(name, shown, pre_standard):
    i = pqc_identity(name)
    assert (i.name, i.post_quantum, i.pre_standard, i.quantum_vulnerable) == (shown, True, pre_standard, False)


@pytest.mark.parametrize("name", ["RSA", "SHA-256", "MLA", "Kyberspace", ""])
def test_other_names_are_not_post_quantum(name):
    assert pqc_identity(name) is None


def test_the_draft_hybrid_group_is_post_quantum_but_pre_standard():
    old = group_identity("X25519Kyber768Draft00")
    assert old.post_quantum and old.pre_standard
    assert not group_identity("X25519MLKEM768").pre_standard
