import datetime
import shutil
import subprocess

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.serialization import pkcs12

from cbomviews.keystore import read_keystore
from lab.keystores import write_jks

PASSWORD = b"lab only"


@pytest.fixture(scope="module")
def pair():
    return make("signing", rsa.generate_private_key(65537, 2048))


def make(name, key):
    when = datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)
    subject = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, name)])
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key()).serial_number(7)
            .not_valid_before(when).not_valid_after(when + datetime.timedelta(days=900)).sign(key, hashes.SHA256()))
    return key, cert


def p12(path, pair, how=None, trusted=()):
    how = how or serialization.BestAvailableEncryption(PASSWORD)
    path.write_bytes(pkcs12.serialize_key_and_certificates(b"ledger key", *pair, list(trusted) or None, how))
    return path


def jks(path, entries, magic=0xFEEDFEED):
    return write_jks(path, [(k, a, c and c.public_bytes(serialization.Encoding.DER)) for k, a, c in entries], magic)


def test_pkcs12_with_a_password_shows_the_key_type_and_certificate(tmp_path, pair):
    store = read_keystore(p12(tmp_path / "a.p12", pair), "a.p12", PASSWORD.decode())
    assert store.format == "PKCS#12" and store.gaps == []
    (entry,) = store.entries
    assert (entry.alias, entry.kind, entry.certificate.key_identity.name) == ("ledger key", "private key", "RSA-2048 key")
    assert entry.certificate.fingerprint == pair[1].fingerprint(hashes.SHA256()).hex()
    assert {i.name for i in store.protection} == {"AES-256 CBC cipher", "PBKDF2-SHA256 key-derivation"}


def test_pkcs12_without_a_password_says_what_it_can(tmp_path, pair):
    store = read_keystore(p12(tmp_path / "a.p12", pair), "a.p12")
    assert [(e.alias, e.kind, e.certificate) for e in store.entries] == [("ledger key", "private key", None)]
    assert "AES-256 CBC cipher" in {i.name for i in store.protection}
    assert "password" in store.gaps[0] and "a.p12" in store.gaps[0]


def test_a_wrong_password_is_a_gap_not_a_crash(tmp_path, pair):
    store = read_keystore(p12(tmp_path / "a.p12", pair), "a.p12", "wrong")
    assert store.entries[0].certificate is None and "password" in store.gaps[0]


def test_old_protection_is_named(tmp_path, pair):
    how = (serialization.PrivateFormat.PKCS12.encryption_builder().kdf_rounds(2048)
           .key_cert_algorithm(pkcs12.PBES.PBESv1SHA1And3KeyTripleDESCBC).build(PASSWORD))
    store = read_keystore(p12(tmp_path / "a.p12", pair, how), "a.p12", PASSWORD.decode())
    assert {i.name for i in store.protection} == {"3DES CBC cipher"}
    assert "3DES" in store.gaps[0]                  # we do not build old ciphers only to read a certificate


def test_an_unprotected_private_key_is_reported_and_not_read(tmp_path, pair):
    store = read_keystore(p12(tmp_path / "a.p12", pair, serialization.NoEncryption()), "a.p12")
    assert store.entries[0].certificate.key_identity.name == "RSA-2048 key"
    assert any("without any protection" in g for g in store.gaps)
    number = pair[0].private_numbers()
    assert all(str(n) not in repr(store) and f"{n:x}" not in repr(store) for n in (number.d, number.p, number.q))


def test_other_certificates_in_a_pkcs12_are_kept_apart_from_the_key(tmp_path, pair):
    other = make("partner", ec.generate_private_key(ec.SECP256R1()))[1]
    store = read_keystore(p12(tmp_path / "a.p12", pair, trusted=[other]), "a.p12", PASSWORD.decode())
    assert sorted((e.kind, e.certificate.key_identity.name) for e in store.entries) == [
        ("private key", "RSA-2048 key"), ("trusted certificate", "EC-P-256 key")]


def test_jks_is_read_without_a_password(tmp_path, pair):
    other = make("partner", ec.generate_private_key(ec.SECP384R1()))[1]
    store = read_keystore(jks(tmp_path / "a.jks", [(1, "signer", pair[1]), (2, "partner", other)]), "a.jks")
    assert [(e.alias, e.kind, e.certificate.key_identity.name) for e in store.entries] == [
        ("signer", "private key", "RSA-2048 key"), ("partner", "trusted certificate", "EC-P-384 key")]
    assert store.format == "JKS" and [i.name for i in store.protection] == ["SHA-1 password protection key-derivation"]
    assert store.protection[0].classically_broken
    assert "SECRETBYTES" not in repr(store)


def test_a_truststore_has_no_key_to_protect(tmp_path, pair):
    assert read_keystore(jks(tmp_path / "a.jks", [(2, "ca", pair[1])]), "a.jks").protection == []


def test_secret_keys_in_jceks_stop_the_reading_with_a_gap(tmp_path, pair):
    store = read_keystore(jks(tmp_path / "a.jceks", [(2, "ca", pair[1]), (3, "aes", None), (2, "late", pair[1])], 0xCECECECE), "a.jceks")
    assert [e.alias for e in store.entries] == ["ca", "aes"] and "1 more" in store.gaps[0]


@pytest.mark.parametrize("data", [b"", b"hello", b"\x30\x82\xff\xff\x02\x01\x03", b"\xfe\xed\xfe\xed\0\0\0\2\0\0\0\5", b"\x30\x80" * 4000, b"\x30" * 90000],
                         ids=["empty", "text", "too long", "no entries", "no length", "deep"])
def test_broken_files_become_gaps(tmp_path, data):
    (tmp_path / "x.p12").write_bytes(data)
    store = read_keystore(tmp_path / "x.p12", "x.p12")
    assert store.entries == [] and len(store.gaps) == 1


def test_missing_file_is_a_gap(tmp_path):
    assert read_keystore(tmp_path / "no.p12", "no.p12").gaps == ["no.p12: this keystore could not be read"]


@pytest.mark.skipif(not shutil.which("keytool"), reason="needs a JDK")
@pytest.mark.parametrize("kind", ["jks", "pkcs12"])
def test_keystores_made_by_keytool(tmp_path, kind):
    path = tmp_path / f"real.{kind}"
    subprocess.run(["keytool", "-genkeypair", "-alias", "pay", "-keyalg", "RSA", "-keysize", "2048", "-dname", "CN=pay", "-storetype", kind,
                    "-keystore", str(path), "-storepass", "lab-only", "-keypass", "lab-only"], check=True, capture_output=True)
    listed = subprocess.run(["keytool", "-list", "-keystore", str(path), "-storepass", "lab-only"], check=True, capture_output=True, text=True).stdout
    store = read_keystore(path, path.name, "lab-only")
    (entry,) = store.entries
    assert (entry.alias, entry.kind, entry.certificate.key_identity.name) == ("pay", "private key", "RSA-2048 key")
    assert entry.certificate.fingerprint.upper() in listed.replace(":", "")


def test_bags_inside_bags_are_read_but_not_without_end():
    from cbomviews.keystore import NESTED, SECRET, Keystore, _bags
    tlv = lambda tag, body: bytes([tag]) + (bytes([len(body)]) if len(body) < 128 else b"\x82" + len(body).to_bytes(2, "big")) + body

    def oid(text):
        first, second, *rest = map(int, text.split("."))
        out = bytes([first * 40 + second])
        for n in rest:
            part = [n & 127]
            while n := n >> 7:
                part.insert(0, n & 127 | 128)
            out += bytes(part)
        return tlv(6, out)
    bag = lambda kind, value: tlv(0x30, oid(kind) + tlv(0xA0, value))
    content = tlv(0x30, bag(SECRET, tlv(0x30, b"")))
    for depth, found in ((1, 1), (4, 1), (9, 0)):
        nested = content
        for _ in range(depth):
            nested = tlv(0x30, bag(NESTED, nested))
        store = Keystore("x.p12", "PKCS#12")
        _bags(nested[2:] if nested[1] < 128 else nested[4:], store, [], [], 0)
        assert len(store.entries) == found, depth
