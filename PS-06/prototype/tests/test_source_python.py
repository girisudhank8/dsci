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
