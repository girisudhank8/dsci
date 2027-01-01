from textwrap import dedent

from cbomviews.source_python import scan_source


def scan(code):
    return scan_source(dedent(code), "app.py")


def names(result, evidence="called"):
    return [f.identity.name for f in result.findings if f.evidence == evidence]


def test_three_libraries_doing_the_same_thing_share_one_identity():
    r = scan("""
        import jwt
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import rsa, padding
        from Crypto.PublicKey import RSA
        from Crypto.Signature import pkcs1_15

        BITS = 2048
        k1 = rsa.generate_private_key(public_exponent=65537, key_size=BITS)
        k1.sign(b"m", padding.PKCS1v15(), hashes.SHA256())
        k2 = RSA.generate(2048)
        pkcs1_15.new(k2).sign(h)
        jwt.encode({}, k1, algorithm="RS256")
    """)
    rsa = [f for f in r.findings if f.identity.family == "RSA"]
    assert {f.identity.name for f in rsa} == {"RSA-2048 PKCS1v15 signature"}
    assert {f.line for f in rsa} == {9, 10, 11, 12, 13}


def test_same_key_type_used_two_ways_gives_two_identities():
    r = scan("""
        from cryptography.hazmat.primitives.asymmetric import rsa, padding
        k = rsa.generate_private_key(65537, 3072)
        k.sign(b"m", padding.PSS(mgf=None, salt_length=32), None)
        k.public_key().encrypt(b"m", padding.OAEP(mgf=None, algorithm=None, label=None))
    """)
    assert {"RSA-3072 PSS signature", "RSA-3072 OAEP encryption"} <= set(names(r))


def test_import_aliases_are_followed():
    r = scan("""
        import hashlib as h
        from hashlib import sha1 as quick
        h.md5(b"x")
        quick(b"x")
        h.new("sha256", b"x")
    """)
    assert names(r) == ["MD5 hash", "SHA-1 hash", "SHA-256 hash"]


def test_comments_strings_and_lookalike_names_are_not_findings():
    r = scan('''
        # hashlib.md5(b"x") and DES3 are gone
        note = "we removed RSA-1024 and md5"
        def md5(x): return x
        des3 = md5("rc4")
    ''')
    assert r.findings == []


def test_algorithm_chosen_at_run_time_is_unresolved_not_guessed():
    r = scan("""
        import hashlib
        def digest(name, data):
            return hashlib.new(name, data)
    """)
    assert [f.identity.resolved for f in r.findings] == [False]


def test_reassigned_constant_is_not_trusted():
    r = scan("""
        from Crypto.PublicKey import RSA
        BITS = 2048
        BITS = 1024
        RSA.generate(BITS)
    """)
    assert [f.identity.params for f in r.findings] == [None]


def test_unused_import_is_linked_and_marked_unused():
    r = scan("""
        from Crypto.Cipher import DES3, AES
        AES.new(b"k" * 16, AES.MODE_GCM)
    """)
    unused = [f for f in r.findings if f.unused]
    assert [(f.identity.name, f.evidence, f.line) for f in unused] == [("3DES cipher", "linked", 2)]
    assert names(r) == ["AES GCM cipher"]


def test_import_that_is_passed_around_is_not_called_unused():
    r = scan("""
        from Crypto.Cipher import DES3
        ENGINES = {"legacy": DES3}
    """)
    assert [(f.evidence, f.unused) for f in r.findings] == [("linked", False)]


def test_server_tls_groups_are_read_with_role():
    r = scan("""
        import ssl
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.set_groups("X25519MLKEM768:X25519")
    """)
    assert [(f.identity.name, f.role) for f in r.findings] == [
        ("X25519MLKEM768 key-exchange", "server"), ("ECDH-X25519 key-exchange", "server")]


def test_client_tls_groups_are_marked_client():
    r = scan("""
        import ssl
        ctx = ssl.create_default_context()
        ctx.set_groups("X25519MLKEM768")
    """)
    assert [f.role for f in r.findings] == ["client"]


def test_listening_ports_are_found():
    r = scan("""
        import uvicorn
        from http.server import HTTPServer
        PORT = 5001
        HTTPServer(("127.0.0.1", PORT), None)
        uvicorn.run("app:app", host="0.0.0.0", port=5002)
        app.run(port=5003)
    """)
    assert [p for p, _ in r.listens] == [5001, 5002, 5003]


def test_port_from_environment_is_a_gap():
    r = scan("""
        import os
        app.run(port=int(os.environ["PORT"]))
    """)
    assert r.listens == []
    assert any("port" in g.lower() for g in r.gaps)


def test_file_that_does_not_parse_is_a_gap():
    r = scan("def broken(:\n")
    assert r.findings == []
    assert len(r.gaps) == 1


def test_md5_marked_not_for_security_is_noted():
    r = scan("""
        import hashlib
        hashlib.md5(b"x", usedforsecurity=False)
    """)
    assert r.findings[0].security_use is False


def test_curve_key_identity_follows_its_use():
    r = scan("""
        from cryptography.hazmat.primitives.asymmetric import ec
        a = ec.generate_private_key(ec.SECP256R1())
        a.sign(b"m", ec.ECDSA(None))
        b = ec.generate_private_key(ec.SECP384R1())
        b.exchange(ec.ECDH(), peer)
    """)
    assert names(r) == ["ECDSA-P-256 signature", "ECDSA-P-256 signature",
                        "ECDH-P-384 key-exchange", "ECDH-P-384 key-exchange"]


def test_same_variable_name_in_two_functions_is_kept_apart():
    r = scan("""
        from Crypto.PublicKey import RSA
        from Crypto.Signature import pss
        def a():
            key = RSA.generate(4096)
            pss.new(key)
        def b():
            key = RSA.generate(2048)
            pss.new(key)
    """)
    assert names(r) == ["RSA-4096 PSS signature"] * 2 + ["RSA-2048 PSS signature"] * 2


def test_post_quantum_keys_in_code():
    r = scan("""
        from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey
        from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
        MLKEM768PrivateKey.generate()
        MLDSA65PrivateKey.generate()
    """)
    assert [f.identity.quantum_vulnerable for f in r.findings] == [False, False]


def test_port_zero_means_any_port_and_is_not_an_address():
    r = scan("""
        from http.server import HTTPServer
        HTTPServer(("127.0.0.1", 0), None)
    """)
    assert r.listens == []


def test_tls_setting_with_unknown_role_is_a_gap():
    r = scan("""
        def harden(ctx):
            ctx.set_groups("X25519MLKEM768")
    """)
    assert [f.role for f in r.findings] == [None]
    assert any("server or a client" in g for g in r.gaps)


# --- added after the comparison with CBOMkit, where both tools missed these ---

def test_keyed_hashes_name_the_hash_inside():
    r = scan("""
        import hashlib, hmac
        from hashlib import sha1
        hmac.new(b"k", b"m", hashlib.sha256)
        hmac.new(b"k", msg=b"m", digestmod="sha512")
        hmac.digest(b"k", b"m", sha1)
        def sign(key, method):
            return hmac.new(key, b"m", digestmod=method)
    """)
    assert [f.identity.name for f in r.findings] == ["HMAC-SHA256 mac", "HMAC-SHA512 mac", "HMAC-SHA1 mac", "HMAC mac"]


def test_password_hashes_and_key_derivation():
    r = scan("""
        import hashlib
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
        from cryptography.hazmat.primitives.kdf.hkdf import HKDF
        from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
        from Crypto.Protocol.KDF import PBKDF2, scrypt
        hashlib.pbkdf2_hmac("sha1", b"p", b"s", 1000)
        hashlib.scrypt(b"p", salt=b"s", n=2, r=8, p=1)
        PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=b"s", iterations=9)
        HKDF(hashes.SHA512(), 32, None, None)
        Scrypt(salt=b"s", length=32, n=2, r=8, p=1)
        PBKDF2("p", b"s")
        scrypt("p", "s", 32, 2, 8, 1)
    """)
    assert [n for n in names(r) if n.endswith("derivation")] == [
        "PBKDF2-SHA1 key-derivation", "scrypt key-derivation", "PBKDF2-SHA256 key-derivation", "HKDF-SHA512 key-derivation",
        "scrypt key-derivation", "PBKDF2 key-derivation", "scrypt key-derivation"]


def test_a_hash_that_is_handed_on_without_a_call_is_linked_not_called():
    r = scan("""
        import hashlib
        from cryptography.hazmat.primitives import hashes
        CHOICES = {"MD5": hashlib.md5, "SHA-256": hashlib.sha256}
        class Algorithm:
            SHA384 = hashes.SHA384
    """)
    assert [(f.identity.name, f.evidence, f.unused, f.line) for f in r.findings] == [
        ("MD5 hash", "linked", False, 4), ("SHA-256 hash", "linked", False, 4), ("SHA-384 hash", "linked", False, 6)]


def test_a_hash_that_is_called_is_not_listed_twice():
    assert names(scan("import hashlib\nhashlib.md5(b'x').hexdigest()\n")) == ["MD5 hash"]
    assert len(scan("import hashlib\nhashlib.md5(b'x').hexdigest()\n").findings) == 1


def test_a_parameter_that_hides_an_import_is_not_the_library():
    r = scan("""
        import jwt
        def decode(jwt):
            return jwt.encode("utf-8")
        def issue(key):
            return jwt.encode({}, key, algorithm="HS256")
    """)
    assert names(r) == ["HMAC-SHA256 mac"]


def test_ciphers_imported_from_their_inner_modules():
    r = scan("""
        from cryptography.hazmat.primitives.ciphers.algorithms import AES
        from cryptography.hazmat.primitives.ciphers.base import Cipher
        from cryptography.hazmat.primitives.ciphers.modes import ECB
        from cryptography.hazmat.decrepit.ciphers.algorithms import ARC4
        from Crypto.Cipher import ARC4 as Old
        Cipher(AES(b"k"), mode=ECB())
        Cipher(ARC4(b"k"), mode=None)
        Old.ARC4Cipher(b"k")
    """)
    assert names(r) == ["AES ECB cipher", "RC4 cipher", "RC4 cipher"]


def test_keys_that_are_loaded_instead_of_made():
    r = scan("""
        from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicNumbers, RSAPrivateNumbers
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey, Ed25519PrivateKey
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey
        RSAPublicNumbers(3, 5)
        RSAPrivateNumbers(1, 2, 3, 4, 5, 6, None)
        Ed25519PublicKey.from_public_bytes(b"x")
        Ed25519PrivateKey.from_private_bytes(b"x")
        X25519PublicKey.from_public_bytes(b"x")
    """)
    assert names(r) == ["RSA key", "RSA key", "EdDSA-Ed25519 signature", "EdDSA-Ed25519 signature", "ECDH-X25519 key-exchange"]


# --- added after the second package set; its score was taken before these ---

def test_token_libraries_with_the_same_shape_as_pyjwt():
    r = scan("""
        from jose import jwt
        from authlib.jose import jwt as third
        jwt.encode({}, key, algorithm="RS256")
        jwt.decode(t, key, algorithms=["ES256"])
        third.encode({"alg": "HS256"}, {}, key)
        third.encode(header, {}, key)
    """)
    assert names(r) == ["RSA PKCS1v15 signature", "ECDSA-P-256 signature", "HMAC-SHA256 mac", "unresolved(chosen at run time) signature"]


def test_key_wrapping_and_hashes_fetched_by_name():
    r = scan("""
        import hashlib
        from cryptography.hazmat.primitives.keywrap import aes_key_wrap
        aes_key_wrap(k, b"x")
        {"md5": getattr(hashlib, "md5", None)}
    """)
    assert [(f.identity.name, f.evidence) for f in r.findings] == [("AES key-wrap cipher", "called"), ("MD5 hash", "linked")]
