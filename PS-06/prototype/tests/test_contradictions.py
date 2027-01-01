from textwrap import dedent

from cbomviews.config_nginx import scan_config
from cbomviews.contradictions import dormant, on_route
from cbomviews.endpoint_tls import FFDHE, GROUPS, RSA_TRANSPORT, EndpointResult
from cbomviews.identity import group_identity
from cbomviews.link import Route
from cbomviews.model import Finding
from cbomviews.source_python import scan_source

AT = "127.0.0.1:8443"
PQ_CODE = """
    import ssl
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.set_groups("X25519MLKEM768")
"""


def code(text):
    return scan_source(dedent(text), "app.py").findings


def config(groups=None, protocols="TLSv1.3"):
    curve = f"ssl_ecdh_curve {groups};" if groups else ""
    return scan_config(f"http {{ server {{ listen 8443 ssl; ssl_protocols {protocols}; {curve} }} }}", "nginx.conf").servers[0]


def endpoint(tls13=(), tls12=()):
    """A probe result in which everything not accepted was clearly refused."""
    r = EndpointResult(AT)
    r.accepted = [Finding("endpoint", "accepted", group_identity(g), AT, None, "TLSv1.3 probe") for g in tls13]
    r.accepted += [Finding("endpoint", "accepted", i, AT, None, "TLSv1.2 probe") for i in tls12]
    seen = {f.identity for f in r.accepted}
    r.refused = [i for i in [group_identity(g) for g in GROUPS] + [RSA_TRANSPORT, FFDHE] if i not in seen]
    return r


def find(server, result, findings=()):
    return on_route(Route(AT, "svc", server), list(findings), result)


def kinds(found):
    return [c.type for c in found]


def test_matching_hybrid_only_setup_is_clean():
    assert find(config("X25519MLKEM768"), endpoint(["X25519MLKEM768"]), code(PQ_CODE)) == []


def test_matching_classical_setup_is_clean():
    # Quantum-vulnerable, so it belongs in the backlog, but nothing disagrees.
    assert find(config("X25519:P-256"), endpoint(["X25519", "P-256"])) == []


def test_declared_fallback():
    c, = find(config("X25519MLKEM768:X25519"), endpoint(["X25519MLKEM768", "X25519"]))
    assert (c.type, c.declared) == ("open-fallback", "yes")
    assert any("nginx.conf:1" in e for e in c.evidence)
    assert any("accepts ECDH-X25519" in e for e in c.evidence)


def test_undeclared_fallback_is_one_finding_not_two():
    c, = find(config("X25519MLKEM768"), endpoint(["X25519MLKEM768", "X25519"]))
    assert (c.type, c.declared) == ("hidden-fallback", "no")


def test_fallback_through_tls12_is_found_and_explained():
    c, = find(config("X25519MLKEM768", "TLSv1.2 TLSv1.3"), endpoint(["X25519MLKEM768"], [RSA_TRANSPORT]))
    assert (c.type, c.declared) == ("open-fallback", "yes")
    assert "TLSv1.2" in c.fix


def test_fallback_with_default_groups_is_unknown():
    c, = find(config(None), endpoint(["X25519MLKEM768", "X25519"]))
    assert (c.type, c.declared) == ("hidden-fallback", "unknown")


def test_code_wants_post_quantum_but_proxy_config_is_classical():
    c, = find(config("X25519"), endpoint(["X25519"]), code(PQ_CODE))
    assert c.type == "blocked-upgrade"
    assert "nginx.conf:1" in c.fix
    assert any("app.py:4" in e for e in c.evidence)


def test_config_wants_post_quantum_but_running_server_refuses():
    c, = find(config("X25519MLKEM768:X25519"), endpoint(["X25519"]))
    assert c.type == "blocked-upgrade"
    assert "running" in c.fix


def test_client_side_setting_does_not_describe_our_own_endpoint():
    client = code("""
        import ssl
        ctx = ssl.create_default_context()
        ctx.set_groups("X25519MLKEM768")
    """)
    assert find(config("X25519"), endpoint(["X25519"]), client) == []


def test_silence_is_never_a_contradiction():
    silent = EndpointResult(AT, inconclusive=["timeout"])
    assert find(config("X25519MLKEM768"), silent, code(PQ_CODE)) == []


def test_unclear_answer_about_post_quantum_blocks_the_claim():
    r = endpoint(["X25519"])
    r.refused = [i for i in r.refused if not i.post_quantum]
    r.inconclusive = ["X25519MLKEM768: timeout"]
    assert "blocked-upgrade" not in kinds(find(config("X25519MLKEM768:X25519"), r))


def test_endpoint_that_accepts_more_than_its_config_drifted():
    c, = find(config("X25519"), endpoint(["X25519", "P-256"]))
    assert c.type == "config-drift"
    assert "P-256" in c.summary


def test_endpoint_already_post_quantum_while_config_is_classical_drifted():
    c, = find(config("X25519"), endpoint(["X25519MLKEM768"]))
    assert c.type == "config-drift"


def test_tls12_accepted_against_config_drifted():
    c, = find(config("X25519", "TLSv1.3"), endpoint(["X25519"], [group_identity("X25519")]))
    assert c.type == "config-drift"
    assert "TLSv1.2" in c.summary


def test_no_config_block_still_shows_the_fallback():
    c, = find(None, endpoint(["X25519MLKEM768", "X25519"]))
    assert (c.type, c.declared) == ("hidden-fallback", "unknown")


def test_unused_import_is_dormant():
    c, = dormant("svc", code("from Crypto.Cipher import DES3\n"))
    assert (c.type, c.service) == ("dormant", "svc")
    assert "app.py:1" in c.evidence[0]


def test_unused_import_is_not_dormant_if_used_elsewhere_in_the_service():
    found = code("from Crypto.Cipher import DES3\n") + code("""
        from Crypto.Cipher import DES3
        DES3.new(b"k" * 24, DES3.MODE_CBC)
    """)
    assert dormant("svc", found) == []


def test_key_does_not_change_when_lines_move():
    before, = find(config("X25519MLKEM768:X25519"), endpoint(["X25519MLKEM768", "X25519"]))
    moved = scan_config("\n\n\nhttp { server { listen 8443 ssl; ssl_protocols TLSv1.3;\n"
                        "ssl_ecdh_curve X25519MLKEM768:X25519; } }", "nginx.conf").servers[0]
    after, = find(moved, endpoint(["X25519MLKEM768", "X25519"]))
    assert before.key == after.key


def test_tls12_fallback_is_undeclared_when_config_allows_only_tls13():
    c, = find(config("X25519MLKEM768", "TLSv1.3"), endpoint(["X25519MLKEM768"], [RSA_TRANSPORT]))
    assert (c.type, c.declared) == ("hidden-fallback", "no")


def test_post_quantum_group_in_the_wrong_directive_is_a_blocked_upgrade():
    server = scan_config("server { listen 8443 ssl; ssl_protocols TLSv1.3;\n ssl_ciphers X25519MLKEM768:HIGH; }", "nginx.conf").servers[0]
    c, = find(server, endpoint(["X25519"]))
    assert c.type == "blocked-upgrade"
    assert "nginx.conf:2" in c.fix and "ssl_ecdh_curve" in c.fix
    assert any("no effect" in e for e in c.evidence)


def test_misplaced_group_is_no_contradiction_if_the_endpoint_accepts_it_anyway():
    server = scan_config("server { listen 8443 ssl; ssl_protocols TLSv1.3;\n ssl_ciphers X25519MLKEM768:HIGH; }", "nginx.conf").servers[0]
    assert find(server, endpoint(["X25519MLKEM768"])) == []


def test_accepting_only_the_old_draft_does_not_satisfy_a_request_for_the_standard():
    found = find(config("X25519MLKEM768"), endpoint(["X25519Kyber768Draft00"]))
    assert "blocked-upgrade" in kinds(found)


# Two sites on one address: the default server's group list applies to both.

def shared(default, own, live):
    first, second = scan_config("http { server { listen 8443 ssl; ssl_protocols TLSv1.3; ssl_ecdh_curve %s; }\n"
                                "server { listen 8443 ssl; server_name own.lab; ssl_protocols TLSv1.3; %s } }"
                                % (default, f"ssl_ecdh_curve {own};" if own else ""), "nginx.conf").servers
    return on_route(Route(AT, "svc", second, "own.lab", governor=first), [], endpoint(live))


def test_upgrade_blocked_by_the_default_server_names_the_right_line():
    c, = shared("X25519", "X25519MLKEM768", ["X25519"])
    assert c.type == "blocked-upgrade"
    assert "nginx.conf:1" in c.fix and "default server" in c.fix and "Reload" not in c.fix
    assert any("nginx.conf:1 is the default server" in e for e in c.evidence)


def test_fallback_that_comes_from_the_default_server():
    c, = shared("X25519MLKEM768:X25519", "X25519MLKEM768", ["X25519MLKEM768", "X25519"])
    assert (c.type, c.declared) == ("open-fallback", "yes")
    assert "nginx.conf:1" in c.fix and any("default server" in e for e in c.evidence)


def test_a_setting_without_effect_is_reported_even_if_the_result_is_good():
    c, = shared("X25519MLKEM768", "X25519", ["X25519MLKEM768"])
    assert c.type == "config-drift" and "has no effect" in c.summary


def test_same_or_missing_list_under_a_default_server_is_clean():
    assert shared("X25519MLKEM768", "X25519MLKEM768", ["X25519MLKEM768"]) == []
    assert shared("X25519MLKEM768", None, ["X25519MLKEM768"]) == []


def test_server_that_follows_neither_list_is_still_drift():
    kinds_found = kinds(shared("X25519", "P-256", ["P-384"]))
    assert kinds_found == ["config-drift"]


def infra(text, name):
    from cbomviews.config_infra import scan_infrastructure
    return scan_infrastructure({"f.tf" if "resource" in text else "f.yaml": text}, {name: AT}).servers[0]


def test_fixes_use_the_words_of_the_place_they_apply_to():
    ingress = infra('kind: ConfigMap\nmetadata: {name: c}\ndata: {ssl-ecdh-curve: "X25519MLKEM768"}\n---\nkind: Ingress\nmetadata: {name: i}\n'
                    "spec: {tls: [{hosts: [a.lab]}]}\n", "Ingress/i")
    (c,) = [c for c in find(ingress, endpoint(["X25519"])) if c.type == "blocked-upgrade"]
    assert "controller has loaded its ConfigMap" in c.fix and "f.yaml:3" in c.fix
    listener = infra('resource "aws_lb_listener" "l" {\n protocol = "TLS"\n ssl_policy = "ELBSecurityPolicy-TLS13-1-3-2021-06"\n}\n', "aws_lb_listener.l")
    (c,) = [c for c in find(listener, endpoint(["X25519", "P-256"]), code(PQ_CODE)) if c.type == "blocked-upgrade"]
    assert "change ssl_policy to ELBSecurityPolicy-TLS13-1-3-PQ-2025-09 at f.tf:3" in c.fix


def test_an_aws_post_quantum_policy_is_an_open_fallback_with_no_policy_to_close_it():
    both = infra('resource "aws_lb_listener" "l" {\n protocol = "TLS"\n ssl_policy = "ELBSecurityPolicy-TLS13-1-3-PQ-2025-09"\n}\n', "aws_lb_listener.l")
    (c,) = [c for c in find(both, endpoint(["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "X25519"])) if c.type == "open-fallback"]
    assert "once AWS offers one" in c.fix


def old_image(version="3.0.17", curve="ssl_ecdh_curve X25519MLKEM768:X25519;"):
    from cbomviews.image import Library
    s = scan_config(f"server {{ listen 8443 ssl; ssl_protocols TLSv1.3; {curve} }}", "a.tar!/etc/nginx/nginx.conf").servers[0]
    s.library = Library("OpenSSL", version, "a.tar!/var/lib/dpkg/status", 1, version >= "3.5")
    return s


def test_an_old_library_is_named_as_the_reason_and_reloading_is_not_advised():
    (c,) = [c for c in find(old_image(), endpoint(["X25519"])) if c.type == "blocked-upgrade"]
    assert "OpenSSL 3.0.17" in c.fix and "3.5 or later" in c.fix and "does not start" in c.fix and "Reload" not in c.fix
    assert any("a.tar!/var/lib/dpkg/status has OpenSSL 3.0.17" in e for e in c.evidence)
    (c,) = [c for c in find(old_image(curve="ssl_ecdh_curve X25519;"), endpoint(["X25519"]), code(PQ_CODE)) if c.type == "blocked-upgrade"]
    assert "Then: Fix the proxy" in c.fix and "Not the other way round" in c.fix
    (c,) = [c for c in find(old_image("3.5.10"), endpoint(["X25519"])) if c.type == "blocked-upgrade"]
    assert "Reload" in c.fix
