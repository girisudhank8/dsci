import io
import tarfile

import pytest

from cbomviews.image import read_image
from lab.images import package, write_image

MAIN = "http {\n  include /etc/nginx/mime.types;\n  include /etc/nginx/conf.d/*.conf;\n}\n"
SITE = "server {\n  listen 8443 ssl;\n  ssl_certificate /etc/nginx/certs/a.pem;\n  ssl_ecdh_curve X25519MLKEM768:X25519;\n  location / { proxy_pass http://app:15017; }\n}\n"
STATUS = "var/lib/dpkg/status"


def read(tmp_path, *layers, at=None, **more):
    path = write_image(tmp_path / "proxy.tar", [(f"step {n}", files) for n, files in enumerate(layers, 1)], **more)
    return read_image(path, "images/proxy.tar", at or {})


def test_libraries_come_from_the_package_list_with_their_layer(tmp_path):
    image = read(tmp_path, {STATUS: package("3.0.17-1~deb12u2") + package("1.10.1-3", "libgcrypt20") + package("1.11.1-1", "libssh2-1t64") + package("1.0", "bash")}, {"a": "x"})
    assert [(x.name, x.version, x.layer, x.post_quantum) for x in image.libraries] == [("OpenSSL", "3.0.17", 1, False), ("Libgcrypt", "1.10.1", 1, None), ("libssh2", "1.11.1", 1, None)]
    assert image.layers == ["step 1", "step 2"] and image.tags == ["lab:1"]


def test_the_last_layer_wins(tmp_path):
    image = read(tmp_path, {STATUS: package("3.0.17-1")}, {STATUS: package("3.5.4-1~deb13u1")}, packed=True)
    assert [(x.version, x.layer, x.post_quantum) for x in image.libraries] == [("3.5.4", 2, True)]


def test_alpine_and_distroless_lists(tmp_path):
    apk = "C:Q1x=\nP:libssl3\nV:3.5.4-r0\nA:x86_64\n\nP:musl\nV:1.2.5-r9\n\n"
    assert [(x.name, x.version) for x in read(tmp_path, {"lib/apk/db/installed": apk}).libraries] == [("OpenSSL", "3.5.4")]
    assert [(x.name, x.version) for x in read(tmp_path, {"var/lib/dpkg/status.d/libssl3": package("3.0.15-1")}).libraries] == [("OpenSSL", "3.0.15")]


def test_a_removed_package_does_not_count(tmp_path):
    assert read(tmp_path, {STATUS: package("3.0.17-1").replace("install ok installed", "deinstall ok config-files")}).libraries == []


def test_a_library_without_a_package_is_found_by_its_own_text(tmp_path):
    image = read(tmp_path, {"opt/ssl/lib/libcrypto.so.3": b"\x7fELF..\0OpenSSL 3.2.1 30 Jan 2024\0.."}, {"usr/lib/python3/cryptography-45.0.1.dist-info/METADATA": "x",
                            "app/lib/bcprov-jdk18on-1.78.1.jar": b"PK"})
    assert [(x.name, x.version, x.file, x.layer) for x in image.libraries] == [
        ("OpenSSL", "3.2.1", "images/proxy.tar!/opt/ssl/lib/libcrypto.so.3", 1),
        ("cryptography (Python)", "45.0.1", "images/proxy.tar!/usr/lib/python3/cryptography-45.0.1.dist-info/METADATA", 2),
        ("Bouncy Castle", "1.78.1", "images/proxy.tar!/app/lib/bcprov-jdk18on-1.78.1.jar", 2)]


def test_the_library_file_and_its_package_are_one_library(tmp_path):
    image = read(tmp_path, {STATUS: package("3.5.4-1"), "usr/lib/x/libcrypto.so.3": b"OpenSSL 3.5.4 30 Sep 2025"})
    assert len(image.libraries) == 1


def test_nginx_settings_certificate_and_library_are_tied_together(tmp_path, certificate):
    image = read(tmp_path, {STATUS: package("3.0.17-1")}, {"etc/nginx/nginx.conf": MAIN, "etc/nginx/conf.d/site.conf": SITE, "etc/nginx/mime.types": "types {}\n"},
                 {"etc/nginx/certs/a.pem": certificate[0].read_bytes()}, at={"images/proxy.tar:8443": "127.0.0.1:18456"})
    (s,) = image.servers
    assert s.where == "images/proxy.tar!/etc/nginx/conf.d/site.conf:1" and s.listens == [("127.0.0.1", 18456, True)]
    assert [g.where for g in s.groups] == ["images/proxy.tar!/etc/nginx/conf.d/site.conf:4"] * 2 and s.targets == [("app", 15017)]
    assert (s.library.version, s.library.post_quantum) == ("3.0.17", False)
    assert [(c.key_identity.name, c.file) for c in s.certificates] == [("RSA-2048 key", "images/proxy.tar!/etc/nginx/certs/a.pem")]
    assert image.certificates == s.certificates and image.layer_of("images/proxy.tar!/etc/nginx/certs/a.pem") == 3
    assert image.gaps == [] and image.used == {"images/proxy.tar:8443"}


def test_without_an_address_or_certificate_it_says_so(tmp_path):
    image = read(tmp_path, {"etc/nginx/nginx.conf": MAIN, "etc/nginx/conf.d/site.conf": SITE})
    assert image.servers[0].listens == [] and image.servers[0].certificates == []
    assert any('"images/proxy.tar:8443"' in g for g in image.gaps) and any("a.pem is not in the image" in g for g in image.gaps)


def test_links_inside_the_image_are_followed(tmp_path):
    image = read(tmp_path, {"etc/nginx/nginx.conf": "http { include sites-enabled/*; }\n", "etc/nginx/sites-available/a": SITE, "etc/nginx/sites-enabled/a": ("->", "../sites-available/a"),
                            "etc/nginx/sites-enabled/loop": ("->", "loop")})
    assert len(image.servers) == 1


def test_a_private_key_in_an_earlier_layer_is_still_in_the_image(tmp_path, certificate):
    key = certificate[1].read_bytes()
    image = read(tmp_path, {"app/tls.key": key, "app/old.key": key, "app/id_rsa.txt": "not a key"}, {"app/.wh.old.key": ""})
    assert [g for g in image.gaps if "private key" in g] == [
        "images/proxy.tar!/app/old.key: a private key was deleted from this image in layer 2, but layer 1 still holds it (not read)",
        "images/proxy.tar!/app/tls.key: a private key is stored in layer 1 of this image (not read)"]
    assert key.splitlines()[1].decode() not in repr(image)


def test_an_emptied_folder_hides_what_was_in_it(tmp_path):
    image = read(tmp_path, {"etc/nginx/nginx.conf": MAIN, "etc/nginx/conf.d/site.conf": SITE}, {"etc/nginx/conf.d/.wh..wh..opq": ""})
    assert image.servers == [] and len(image.layers) == 2


def test_trusted_roots_are_counted_and_not_listed(tmp_path, certificate):
    pem = certificate[0].read_bytes()
    image = read(tmp_path, {"etc/ssl/certs/ca-certificates.crt": pem * 3, "usr/share/ca-certificates/x/a.crt": pem, "usr/lib/certifi/cacert.pem": pem})
    assert image.certificates == [] and image.trusted == 3


def test_keystores_inside_an_image(tmp_path):
    from lab.keystores import write_jks
    store = write_jks(tmp_path / "t.jks", [(3, "s", None)], 0xCECECECE)
    image = read(tmp_path, {"app/t.jks": store.read_bytes()})
    assert [(k.file, k.format) for k in image.keystores] == [("images/proxy.tar!/app/t.jks", "JCEKS")]


def test_ssh_server_in_an_image(tmp_path):
    image = read(tmp_path, {STATUS: package("1:9.2p1-2+deb12u7", "openssh-server"), "etc/ssh/sshd_config": "Include /etc/ssh/sshd_config.d/*.conf\n",
                            "etc/ssh/sshd_config.d/a.conf": "KexAlgorithms mlkem768x25519-sha256\n"}, at={"images/proxy.tar:22": "127.0.0.1:18022"})
    (s,) = image.servers
    assert s.protocol == "SSH" and s.listens == [("127.0.0.1", 18022, True)] and (s.library.name, s.library.version, s.library.post_quantum) == ("OpenSSH", "9.2", False)
    assert s.groups[0].where == "images/proxy.tar!/etc/ssh/sshd_config.d/a.conf:1"


@pytest.mark.parametrize("content", [b"", b"not a tar", None])
def test_something_else_is_a_gap(tmp_path, content):
    path = tmp_path / "x.tar"
    if content is None:
        with tarfile.open(path, "w") as tar:
            tar.addfile(tarfile.TarInfo("other"), io.BytesIO())
    else:
        path.write_bytes(content)
    image = read_image(path, "x.tar", {})
    assert image.libraries == [] and len(image.gaps) == 1 and "docker save" in image.gaps[0]


def test_names_that_climb_out_are_ignored(tmp_path):
    image = read(tmp_path, {"etc/nginx/nginx.conf": "http { include ../../../../*.conf; }\n", "../../evil.conf": SITE, "etc/nginx/../../x.conf": SITE})
    assert image.servers == [] and not list(tmp_path.rglob("evil.conf"))


def test_an_rpm_list_is_a_gap(tmp_path):
    assert any("RPM" in g for g in read(tmp_path, {"var/lib/rpm/rpmdb.sqlite": b"SQLite"}).gaps)


def test_a_deletion_only_hides_earlier_layers(tmp_path):
    new = SITE.replace("8443", "9443")
    image = read(tmp_path, {"etc/nginx/nginx.conf": MAIN, "etc/nginx/conf.d/old.conf": SITE, "etc/nginx/conf.d/link.conf": ("->", "old.conf"), "a/bcprov-jdk18on-1.1.jar": "x", STATUS: package("3.0.1")},
                 {"etc/nginx/conf.d/new.conf": new, "etc/nginx/conf.d/.wh..wh..opq": "", "a/.wh..wh..opq": "", "b/bcprov-jdk18on-1.2.jar": "x", "b/.wh.bcprov-jdk18on-1.2.jar": "",
                  "var/lib/dpkg/.wh.status": ""})
    assert [s.where for s in image.servers] == ["images/proxy.tar!/etc/nginx/conf.d/new.conf:1"]
    assert [(x.name, x.version) for x in image.libraries] == [("Bouncy Castle", "1.2")]


def test_the_layer_that_brought_a_library_and_not_the_last_to_touch_the_list(tmp_path):
    image = read(tmp_path, {STATUS: package("3.0.1")}, {STATUS: package("3.5.4")}, {STATUS: package("3.5.4") + package("1", "bash")})
    assert [(x.version, x.layer) for x in image.libraries] == [("3.5.4", 2)]


def test_a_key_replaced_by_another_key_is_in_both_layers_and_kept_in_neither(tmp_path, certificate):
    from cbomviews.image import _Files
    both = certificate[0].read_bytes() + certificate[1].read_bytes()
    image = read(tmp_path, {"app/a.pem": both}, {"app/a.pem": both})
    assert len([g for g in image.gaps if "private key" in g]) == 2 and len(image.certificates) == 1
    assert any("deleted from this image in layer 2" in g for g in read(tmp_path, {"app/a.pem": both}, {"app/a.pem": "empty"}).gaps)
    files = _Files("x!/")
    files.add("app/a.pem", 1, both)
    assert b"PRIVATE" not in files.seen["app/a.pem"][1] and b"BEGIN CERTIFICATE" in files.seen["app/a.pem"][1]


def test_what_is_not_a_tls_server_or_not_included_is_left_out(tmp_path):
    image = read(tmp_path, {"etc/nginx/nginx.conf": MAIN, "etc/nginx/conf.d/plain.conf": "server { listen 80; }", "etc/nginx/conf.d/off.conf/site.conf": SITE,
                            "../lib/libcrypto.so.3": b"OpenSSL 3.2.1 30 Jan 2024"})
    assert image.servers == [] and image.libraries == []


def test_a_file_that_is_too_large_is_a_gap(tmp_path, monkeypatch):
    monkeypatch.setattr("cbomviews.image.MAX_FILE", 10)
    image = read(tmp_path, {"lib/libcrypto.so.3": b"OpenSSL 3.2.1 30 Jan 2024"})
    assert image.libraries == [] and any("too large" in g for g in image.gaps)
