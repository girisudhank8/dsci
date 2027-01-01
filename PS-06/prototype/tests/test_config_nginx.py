from textwrap import dedent

from cbomviews.config_nginx import scan_config


def scan(text, **kw):
    return scan_config(dedent(text), "nginx.conf", **kw)


def test_server_block_is_read():
    r = scan("""
        http {
          server {
            listen 127.0.0.1:8443 ssl;
            server_name pay.lab;
            ssl_certificate certs/pay.pem;
            ssl_certificate_key certs/pay.key;
            ssl_protocols TLSv1.3;
            ssl_ecdh_curve X25519MLKEM768:X25519;
            location / { proxy_pass http://127.0.0.1:5001; }
          }
        }
    """)
    s = r.servers[0]
    assert s.listens == [("127.0.0.1", 8443, True)]
    assert s.names == ["pay.lab"]
    assert s.protocols == ["TLSv1.3"]
    assert s.targets == [("127.0.0.1", 5001)]
    assert s.certificates == ["certs/pay.pem"]
    assert [(f.identity.name, f.line, f.evidence) for f in s.groups] == [
        ("X25519MLKEM768 key-exchange", 9, "configured"), ("ECDH-X25519 key-exchange", 9, "configured")]


def test_http_level_settings_are_inherited_and_overridden():
    r = scan("""
        http {
          ssl_ecdh_curve prime256v1;
          ssl_protocols TLSv1.2;
          server { listen 1 ssl; }
          server { listen 2 ssl; ssl_ecdh_curve X25519MLKEM768; ssl_protocols TLSv1.3; }
        }
    """)
    assert [[f.identity.name for f in s.groups] for s in r.servers] == [
        ["ECDH-P-256 key-exchange"], ["X25519MLKEM768 key-exchange"]]
    assert [s.protocols for s in r.servers] == [["TLSv1.2"], ["TLSv1.3"]]


def test_default_groups_are_unknown_not_assumed():
    r = scan("http { server { listen 443 ssl; } }")
    assert r.servers[0].groups is None
    assert any("ssl_ecdh_curve" in g for g in r.gaps)


def test_auto_is_the_same_as_not_set():
    r = scan("http { server { listen 443 ssl; ssl_ecdh_curve auto; } }")
    assert r.servers[0].groups is None


def test_upstream_names_are_resolved():
    r = scan("""
        http {
          upstream app { server 127.0.0.1:5001 weight=2; server 127.0.0.1:5002; }
          server { listen 443 ssl; location / { proxy_pass https://app/v1; } }
        }
    """)
    assert r.servers[0].targets == [("127.0.0.1", 5001), ("127.0.0.1", 5002)]


def test_variable_target_is_a_gap():
    r = scan("http { server { listen 443 ssl; location / { proxy_pass http://$backend; } } }")
    assert r.servers[0].targets == []
    assert any("proxy_pass" in g for g in r.gaps)


def test_comments_and_quoted_text_are_not_directives():
    r = scan("""
        http { server { listen 443 ssl;
          # ssl_ecdh_curve X25519;
          add_header X-Note "a; ssl_ecdh_curve X448; }";
          ssl_ecdh_curve "X25519MLKEM768 / X25519";
        } }
    """)
    assert [f.identity.name for f in r.servers[0].groups] == [
        "X25519MLKEM768 key-exchange", "ECDH-X25519 key-exchange"]


def test_include_without_a_folder_is_a_gap():
    r = scan("http { include sites/*.conf; }")
    assert any("include" in g for g in r.gaps)


def test_include_is_followed(tmp_path):
    (tmp_path / "sites").mkdir()
    (tmp_path / "sites" / "a.conf").write_text("server { listen 9443 ssl; ssl_ecdh_curve X25519; }")
    r = scan("http { include sites/*.conf; }", folder=tmp_path)
    assert r.servers[0].listens == [("*", 9443, True)]
    assert r.servers[0].groups[0].file == "sites/a.conf"


def test_plain_http_server_has_no_tls_finding():
    r = scan("http { server { listen 80; } }")
    assert r.servers[0].listens == [("*", 80, False)]
    assert r.gaps == []


def test_broken_config_is_a_gap():
    r = scan("http { server { listen 443 ssl;")
    assert any("not closed" in g for g in r.gaps)


def test_group_names_inside_ssl_ciphers_are_reported_as_having_no_effect():
    """The mistake in Qubit-Guard's own nginx template: OpenSSL drops these names without an error."""
    r = scan("""
        server {
          listen 443 ssl;
          ssl_ecdh_curve X25519;
          ssl_ciphers x25519_kyber768:X25519MLKEM768:ECDHE-RSA-AES256-GCM-SHA384;
        }
    """)
    s = r.servers[0]
    assert [f.identity.name for f in s.misplaced] == ["X25519Kyber768Draft00 key-exchange", "X25519MLKEM768 key-exchange"]
    assert [f.identity.name for f in s.groups] == ["ECDH-X25519 key-exchange"]
    assert any("nginx.conf:5" in g and "ssl_ecdh_curve" in g for g in r.gaps)


def test_ordinary_cipher_lists_are_fine():
    r = scan("server { listen 443 ssl; ssl_ecdh_curve X25519; ssl_ciphers HIGH:!aNULL:ECDHE-RSA-AES256-GCM-SHA384; }")
    assert r.servers[0].misplaced == [] and r.gaps == []


def test_include_with_a_full_path_or_outside_the_folder_is_a_gap(tmp_path):
    (tmp_path / "secret.conf").write_text("server { listen 1 ssl; }")
    (tmp_path / "nginx").mkdir()
    for pattern in ("/etc/nginx/conf.d/*.conf", "../secret.conf"):
        r = scan_config(f"http {{ include {pattern}; }}", "nginx.conf", tmp_path / "nginx")
        assert r.servers == [] and any("was not followed" in g for g in r.gaps)


def test_a_file_that_includes_itself_ends(tmp_path):
    (tmp_path / "a.conf").write_text("include a.conf;")
    assert scan_config("include a.conf;", "nginx.conf", tmp_path).servers == []
