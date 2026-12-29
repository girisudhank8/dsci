from cbomviews.certs import read_certificate


def test_certificate_facts_are_public_only(certificate):
    cert_path, key_path = certificate
    c = read_certificate(cert_path, "certs/test.pem")
    assert c.key_identity.name == "RSA-2048 key"
    assert c.signature_identity.name == "RSA-2048 PKCS1v15 signature"
    assert "CN=test" in c.subject
    assert len(c.fingerprint) == 64
    assert c.not_after > c.not_before


def test_private_key_block_in_the_same_file_is_reported_not_read(certificate, tmp_path):
    cert_path, key_path = certificate
    both = tmp_path / "both.pem"
    both.write_text(key_path.read_text() + cert_path.read_text())
    c = read_certificate(both, "both.pem")
    assert c.holds_private_key is True
    secret = [line for line in key_path.read_text().splitlines() if "-----" not in line]
    assert not any(line in repr(c) for line in secret)


def test_missing_or_bad_certificate_gives_none(tmp_path):
    bad = tmp_path / "bad.pem"
    bad.write_text("not a certificate")
    assert read_certificate(bad, "bad.pem") is None
    assert read_certificate(tmp_path / "missing.pem", "missing.pem") is None
