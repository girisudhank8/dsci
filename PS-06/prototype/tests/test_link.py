from cbomviews.config_nginx import scan_config
from cbomviews.link import Service, link


def servers(text):
    return scan_config("http { " + text + " }", "nginx.conf").servers


def service(name, *ports, host=None):
    return Service(name, listens=[(p, f"{name}/app.py:{i + 1}") for i, p in enumerate(ports)], host=host)


def routes(links):
    return [(r.endpoint, r.service, r.server.where if r.server else None) for r in links.routes]


def test_app_config_and_endpoint_are_joined_by_ports():
    s = servers("server { listen 8443 ssl; location / { proxy_pass http://127.0.0.1:5001; } }")
    links = link([service("pay", 5001)], s, ["127.0.0.1:8443"])
    assert routes(links) == [("127.0.0.1:8443", "pay", "nginx.conf:1")]
    assert links.gaps == []
    assert "pay/app.py:1" in " ".join(links.routes[0].basis)


def test_app_without_a_proxy_is_joined_directly():
    links = link([service("pay", 8443)], [], ["127.0.0.1:8443"])
    assert routes(links) == [("127.0.0.1:8443", "pay", None)]


def test_two_apps_on_the_same_port_are_not_guessed():
    s = servers("server { listen 8443 ssl; location / { proxy_pass http://10.0.0.7:5001; } }")
    links = link([service("a", 5001), service("b", 5001)], s, ["127.0.0.1:8443"])
    assert routes(links) == [("127.0.0.1:8443", None, "nginx.conf:1")]
    assert any("a, b" in g for g in links.gaps)


def test_owner_supplied_host_settles_the_tie():
    s = servers("server { listen 8443 ssl; location / { proxy_pass http://10.0.0.7:5001; } }")
    links = link([service("a", 5001, host="10.0.0.6"), service("b", 5001, host="10.0.0.7")], s, ["127.0.0.1:8443"])
    assert routes(links) == [("127.0.0.1:8443", "b", "nginx.conf:1")]


def test_listen_address_must_match():
    s = servers("server { listen 10.0.0.9:8443 ssl; location / { proxy_pass http://127.0.0.1:5001; } }")
    links = link([service("pay", 5001)], s, ["127.0.0.1:8443"])
    assert routes(links) == [("127.0.0.1:8443", None, None)]


def test_several_names_on_one_port_get_one_route_each():
    s = servers("""server { listen 8443 ssl; server_name a.lab; location / { proxy_pass http://127.0.0.1:1; } }
                   server { listen 8443 ssl; server_name b.lab; location / { proxy_pass http://127.0.0.1:2; } }""")
    links = link([service("a", 1), service("b", 2)], s, ["127.0.0.1:8443"])
    assert [(r.service, r.sni) for r in links.routes] == [("a", "a.lab"), ("b", "b.lab")]


def test_everything_left_over_is_a_gap():
    s = servers("server { listen 9999 ssl; location / { proxy_pass http://127.0.0.1:7; } }")
    links = link([service("lonely", 5001), service("no_port")], s, ["127.0.0.1:8443"])
    text = "\n".join(links.gaps)
    assert "127.0.0.1:8443" in text and "lonely" in text and "no_port" in text and "nginx.conf:1" in text


def test_plain_http_listener_is_not_a_tls_route():
    s = servers("server { listen 8443; location / { proxy_pass http://127.0.0.1:5001; } }")
    assert routes(link([service("pay", 5001)], s, ["127.0.0.1:8443"])) == [("127.0.0.1:8443", None, None)]


# nginx decides the key-exchange groups in the default server, before it knows which site was asked for.

SHARED = """server { listen 8443 ssl; server_name a.lab; }
            server { listen 8443 ssl %s; server_name b.lab; }"""


def governors(text, endpoint="127.0.0.1:8443"):
    links = link([], servers(text), [endpoint])
    return {r.sni: r.governor.names[0] if r.governor else None for r in links.routes}


def test_first_block_is_the_default_server_when_none_is_marked():
    assert governors(SHARED % "") == {"a.lab": None, "b.lab": "a.lab"}


def test_marked_default_server_wins_over_order():
    assert governors(SHARED % "default_server") == {"a.lab": "b.lab", "b.lab": None}


def test_default_on_another_port_does_not_count():
    assert governors("""server { listen 9443 ssl default_server; listen 8443 ssl; server_name a.lab; }
                        server { listen 8443 ssl; server_name b.lab; }""") == {"a.lab": None, "b.lab": "a.lab"}


def test_an_exact_address_hides_blocks_that_listen_on_every_address():
    text = """server { listen 8443 ssl default_server; server_name any.lab; }
              server { listen 127.0.0.1:8443 ssl; server_name exact.lab; }"""
    assert governors(text) == {"exact.lab": None}


def test_a_default_mark_for_another_port_does_not_beat_the_first_block():
    assert governors("""server { listen 8443 ssl; server_name a.lab; }
                        server { listen 9443 ssl default_server; listen 8443 ssl; server_name b.lab; }""") == {"a.lab": None, "b.lab": "a.lab"}
