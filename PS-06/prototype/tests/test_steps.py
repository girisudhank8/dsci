from pathlib import Path
from types import SimpleNamespace

import pytest

from cbomviews.clients import Outcome, load
from cbomviews.config_nginx import scan_config
from cbomviews.contradictions import on_route
from cbomviews.endpoint_tls import RSA_TRANSPORT, EndpointResult
from cbomviews.identity import Identity, group_identity
from cbomviews.link import Route
from cbomviews.model import Finding
from cbomviews.rank import Facts, rank
from cbomviews.steps import migration_steps

CLIENTS = Path(__file__).parent.parent / "lab" / "clients"
CHROME, JAVA = load(CLIENTS / "chrome-159.hello"), load(CLIENTS / "java-26.hello")
AT = "127.0.0.1:8443"
KEY = Identity("RSA", "2048", None, "key")
IMPORTANT, MINOR = Facts(25, 1, "high", "internet"), Facts(0, 1, "low", "internal")


def server(groups, protocols="TLSv1.3"):
    curve = f"ssl_ecdh_curve {groups};" if groups else ""
    return scan_config(f"server {{ listen 8443 ssl; ssl_protocols {protocols}; {curve} }}", "nginx.conf").servers[0]


def result(groups, clients=(), tls12=(), at=AT):
    r = EndpointResult(at)
    r.accepted = [Finding("endpoint", "accepted", group_identity(g), at, None, "TLSv1.3 probe") for g in groups]
    r.accepted += [Finding("endpoint", "accepted", i, at, None, "TLSv1.2 probe") for i in tls12]
    names = {f.identity for f in r.accepted}
    r.refused = [i for i in map(group_identity, ("X25519MLKEM768", "X25519", "P-256")) if i not in names]
    for c in clients:
        both = c.offers & names
        best = next((i for i in both if i.post_quantum), next(iter(both), None))
        r.clients.append(Outcome(c, "refused" if not best else "post-quantum" if best.post_quantum else "classical", best))
    return r


def steps(*seen, facts=IMPORTANT, code=(), certificate=None):
    """seen: (service, server block or None, probe result), like one scan would have."""
    routes, items, found = [], [], []
    for name, block, answer in seen:
        route = Route(answer.address, name, block)
        views = list(code) + (list(block.groups or []) if block else []) + answer.accepted
        views += [Finding("certificate", "present", KEY, "a.pem")] if certificate else []
        routes.append((route, answer, [certificate] if certificate else []))
        items += rank(name, facts, views)
        found += on_route(route, list(code), answer)
    return migration_steps(routes, items, found)


def by_kind(found):
    return {s.kind: s for s in found}


def test_first_allow_post_quantum_then_update_clients_then_close():
    s = by_kind(steps(("pay", server("X25519:P-256"), result(["X25519", "P-256"], [CHROME, JAVA]))))
    assert list(s) == ["allow", "client", "close"]
    assert (s["allow"].wave, s["client"].wave, s["close"].wave) == (1, 1, 2)
    assert set(s["close"].needs) == {s["allow"].key, s["client"].key}
    assert "java-26" in s["client"].action and "chrome" not in s["client"].action


def test_allowing_keeps_what_works_today():
    """Replacing the list instead of extending it would lock old clients out."""
    s = by_kind(steps(("pay", server("X25519:P-256"), result(["X25519", "P-256"], [CHROME, JAVA]))))
    assert s["allow"].setting == {"where": "nginx.conf:1", "directive": "ssl_ecdh_curve", "groups": "X25519MLKEM768:X25519:P-256"}
    assert "nginx.conf:1" in s["allow"].action and "keep" in s["allow"].action


def test_groups_nobody_wrote_down_are_kept_as_the_endpoint_showed_them():
    s = by_kind(steps(("pay", server(None), result(["X25519", "P-256"], [JAVA]))))
    assert s["allow"].setting == {"where": "nginx.conf:1", "directive": "ssl_ecdh_curve", "groups": "X25519MLKEM768:X25519:P-256"}


def test_reloading_into_a_stricter_file_would_cut_java_off_so_the_plan_widens_the_file():
    """The file allows only post-quantum, and the running server does not follow it yet."""
    s = by_kind(steps(("pay", server("X25519MLKEM768"), result(["X25519"], [CHROME, JAVA]))))
    assert s["allow"].setting["groups"] == "X25519MLKEM768:X25519"
    assert "java-26" in s["allow"].action and "chrome" not in s["allow"].action


def test_nothing_to_allow_when_modern_clients_already_get_it():
    s = by_kind(steps(("pay", server("X25519MLKEM768:X25519"), result(["X25519MLKEM768", "X25519"], [CHROME, JAVA]))))
    assert list(s) == ["client", "close"]


def test_no_client_step_when_every_recorded_client_is_ready():
    s = by_kind(steps(("pay", server("X25519MLKEM768:X25519"), result(["X25519MLKEM768", "X25519"], [CHROME]))))
    assert list(s) == ["close"] and s["close"].wave == 1 and "not recorded" in s["close"].note


def test_closing_waits_until_somebody_finds_out_who_connects():
    s = by_kind(steps(("pay", server("X25519MLKEM768:X25519"), result(["X25519MLKEM768", "X25519"]))))
    assert list(s) == ["learn", "close"] and s["close"].needs == [s["learn"].key]
    assert "record" in s["learn"].action


def test_an_endpoint_that_gave_no_answer_must_answer_first():
    s = by_kind(steps(("pay", server("X25519MLKEM768:X25519"), EndpointResult(AT))))
    assert list(s) == ["learn", "close"] and "answer" in s["learn"].action


def test_tls12_is_part_of_closing():
    s = by_kind(steps(("pay", server("X25519MLKEM768", "TLSv1.2 TLSv1.3"), result(["X25519MLKEM768"], [CHROME], [RSA_TRANSPORT]))))
    assert s["close"].action == "Turn off TLSv1.2 (nginx.conf:1)"


def test_nothing_waits_for_a_client_that_is_already_refused():
    s = steps(("pay", server("X25519MLKEM768", "TLSv1.2 TLSv1.3"), result(["X25519MLKEM768"], [CHROME, JAVA], [RSA_TRANSPORT])),
              certificate=cert("CN=a"))
    assert [x.kind for x in s] == ["close", "certificate"]


def test_one_change_for_two_sites_on_the_same_port():
    config = """server { listen 8443 ssl; server_name a; ssl_protocols TLSv1.3; ssl_ecdh_curve X25519; }
                server { listen 8443 ssl; server_name b; ssl_protocols TLSv1.3; ssl_ecdh_curve X25519MLKEM768; }"""
    first, second = scan_config(config, "nginx.conf").servers
    live = result(["X25519"], [CHROME])
    seen = [(Route(AT, "a", first), live, []), (Route(AT, "b", second, "b", governor=first), live, [])]
    found = [c for r, answer, _ in seen for c in on_route(r, [], answer)]
    items = rank("a", MINOR, live.accepted) + rank("b", IMPORTANT, live.accepted)
    s = [x for x in migration_steps(seen, items, found) if x.kind == "allow"]
    assert len(s) == 1 and s[0].services == ["a", "b"]
    assert s[0].tier == 1                                               # the more urgent service decides
    assert s[0].setting["where"] == "nginx.conf:1" and [k for k in s[0].closes if k.startswith("blocked-upgrade|b")]


def test_a_client_update_shared_by_many_endpoints_is_one_step_and_comes_first():
    at2 = "127.0.0.1:9443"
    s = steps(("a", server("X25519MLKEM768:X25519"), result(["X25519MLKEM768", "X25519"], [JAVA])),
              ("b", server("X25519MLKEM768:X25519"), result(["X25519MLKEM768", "X25519"], [JAVA], at=at2)))
    client, = [x for x in s if x.kind == "client"]
    assert s[0] is client and client.unlocks == 2 and client.services == ["a", "b"]


def test_a_step_is_as_urgent_as_the_most_urgent_thing_that_waits_for_it():
    s = by_kind(steps(("pay", server("X25519MLKEM768:X25519"), result(["X25519MLKEM768", "X25519"], [JAVA]))))
    assert s["client"].tier == s["close"].tier == 1


def cert(issuer):
    from datetime import datetime, timezone

    from cbomviews.certs import Certificate
    when = datetime(2027, 6, 1, tzinfo=timezone.utc)
    return Certificate("a.pem", "CN=a", issuer, "1", when, when, KEY, KEY, "sha256", "ff", issuer == "CN=a", False)


def test_the_issuer_and_the_clients_come_before_the_certificate():
    s = steps(("pay", server("X25519MLKEM768:X25519"), result(["X25519MLKEM768", "X25519"], [CHROME, JAVA])), certificate=cert("CN=Lab CA"))
    issuer, = [x for x in s if x.kind == "issuer"]
    client, = [x for x in s if x.kind == "client" and "ML-DSA" in x.action]
    leaf, = [x for x in s if x.kind == "certificate"]
    assert "CN=Lab CA" in issuer.action and "java-26" in client.action and "ML-DSA" in client.action
    assert set(leaf.needs) == {issuer.key, client.key} and leaf.wave == 2


def test_a_certificate_step_names_only_the_site_that_uses_it():
    from dataclasses import replace
    live, one, two = result(["X25519MLKEM768"], [CHROME]), cert("CN=a"), replace(cert("CN=a"), file="b.pem", fingerprint="fe")
    seen = [(Route(AT, "a", server("X25519MLKEM768")), live, [one]), (Route(AT, "b", server("X25519MLKEM768")), live, [two])]
    assert {x.where[0]: x.services for x in migration_steps(seen, [], [])} == {"a.pem": ["a"], "b.pem": ["b"]}


def test_a_self_signed_certificate_has_no_issuer_step():
    s = steps(("pay", server("X25519MLKEM768"), result(["X25519MLKEM768"], [CHROME])), certificate=cert("CN=a"))
    assert [x.kind for x in s] == ["certificate"]


@pytest.mark.parametrize("function,kind,words", [
    ("signature", "code", "everyone who checks"), ("hash", "code", "SHA-256"), ("key-exchange", "code", "X25519MLKEM768")])
def test_choices_made_in_code_become_their_own_step(function, kind, words):
    identity = {"signature": Identity("RSA", "2048", "PSS", "signature"), "hash": Identity("MD5", None, None, "hash"),
                "key-exchange": group_identity("X25519")}[function]
    code = [Finding("code", "called", identity, "app.py", n) for n in (3, 9)]
    s, = [x for x in steps(("pay", server("X25519MLKEM768"), result(["X25519MLKEM768"], [CHROME])), code=code) if x.kind == kind]
    assert words in s.action + s.note and "app.py:3" in s.where and "app.py:9" in s.where


def test_every_backlog_item_and_every_live_contradiction_belongs_to_a_step():
    code = [Finding("code", "called", Identity("MD5", None, None, "hash"), "app.py", 3),
            Finding("code", "called", group_identity("X25519"), "app.py", 4)]
    route = Route(AT, "pay", server("X25519", "TLSv1.2 TLSv1.3"))
    live = result(["X25519"], [CHROME, JAVA], [RSA_TRANSPORT])
    items = rank("pay", IMPORTANT, code + route.server.groups + live.accepted + [Finding("certificate", "present", KEY, "a.pem")])
    found = on_route(route, [], live)
    covered = {k for s in migration_steps([(route, live, [cert("CN=a")])], items, found) for k in s.closes}
    assert {i.key for i in items} | {c.key for c in found} <= covered


def test_steps_are_listed_in_an_order_that_can_be_followed():
    s = steps(("pay", server("X25519"), result(["X25519"], [CHROME, JAVA])), certificate=cert("CN=Lab CA"))
    done = set()
    for x in s:
        assert set(x.needs) <= done
        done.add(x.key)


def test_a_server_that_picks_classical_for_able_clients_has_to_be_reordered():
    live = result(["X25519", "X25519MLKEM768"], [CHROME])
    live.clients = [Outcome(CHROME, "classical", group_identity("X25519"))]
    s = by_kind(steps(("pay", server("X25519:X25519MLKEM768"), live)))
    assert s["allow"].setting["groups"] == "X25519MLKEM768:X25519" and s["allow"].action.startswith("Move")
    assert any(k.startswith("silent-downgrade") for k in s["allow"].closes)


def test_the_order_of_the_other_groups_is_not_changed():
    s = by_kind(steps(("pay", server("P-256:X25519"), result(["X25519", "P-256"], [CHROME]))))
    assert s["allow"].setting["groups"] == "X25519MLKEM768:P-256:X25519"


def test_a_certificate_shared_by_two_services_is_one_step_for_both():
    live, shared = result(["X25519MLKEM768"], [CHROME]), cert("CN=a")
    seen = [(Route(at, name, server("X25519MLKEM768")), live, [shared]) for name, at in (("a", AT), ("b", "127.0.0.1:9443"))]
    items = [i for name in ("a", "b") for i in rank(name, IMPORTANT, [Finding("certificate", "present", KEY, "a.pem")])]
    s, = migration_steps(seen, items, [])
    assert s.services == ["a", "b"] and s.closes == ["a|RSA-2048 key", "b|RSA-2048 key"]


def policy(name, extra=""):
    from cbomviews.config_infra import scan_infrastructure
    text = f'resource "aws_lb_listener" "x" {{\n  protocol = "HTTPS"\n  ssl_policy = {name}\n{extra}}}\n'
    return scan_infrastructure({"main.tf": text}, {"aws_lb_listener.x": AT}).servers[0]


def test_an_aws_listener_gets_a_new_policy_and_not_a_group_list():
    s = by_kind(steps(("a", policy('"ELBSecurityPolicy-TLS13-1-3-2021-06"'), result(["X25519", "P-256"], [CHROME, JAVA]))))
    assert s["allow"].setting == {"where": "main.tf:3", "directive": "ssl_policy", "groups": "ELBSecurityPolicy-TLS13-1-3-PQ-2025-09"}
    assert "keeps every TLS version, cipher and group" in s["allow"].action and s["allow"].note == "Needs a security policy with PQ in its name on that server"
    assert "once AWS offers one" in s["close"].action


def test_an_aws_policy_that_would_cut_a_client_off_is_not_proposed():
    strict = policy('"ELBSecurityPolicy-TLS13-1-3-RFC9151-FIPS-2023-07"')       # its nearest policy offers P-384 and ML-KEM-1024 only
    only_x25519 = SimpleNamespace(name="old-app", offers={group_identity("X25519")}, classical_first=False, checks_ml_dsa=False)
    s = by_kind(steps(("a", strict, result(["X25519"], [only_x25519]))))
    assert s["allow"].setting is None and "old-app would lose access" in s["allow"].action


def test_an_unknown_policy_is_never_written_as_a_group_list():
    s = by_kind(steps(("a", policy("var.x"), result(["X25519"], [JAVA]))))
    assert s["allow"].setting is None and "ssl_policy" in s["allow"].action and "X25519MLKEM768 first" not in s["allow"].action


def test_kubernetes_lists_are_written_in_the_words_of_the_controller():
    from cbomviews.config_infra import scan_infrastructure
    text = "kind: TLSOption\nmetadata: {name: d}\nspec: {minVersion: VersionTLS13, curvePreferences: [CurveP256, X25519]}\n"
    block = scan_infrastructure({"t.yaml": text}, {"TLSOption/d": AT}).servers[0]
    s = by_kind(steps(("a", block, result(["X25519", "P-256"], [JAVA]))))
    assert s["allow"].setting == {"where": "t.yaml:3", "directive": "curvePreferences", "groups": "X25519MLKEM768, CurveP256, X25519"}
    assert "Traefik" in s["allow"].note


def test_the_library_is_updated_before_the_list_because_nginx_would_not_start():
    from test_contradictions import old_image
    for curve in ("ssl_ecdh_curve X25519;", "ssl_ecdh_curve X25519MLKEM768:X25519;"):
        s = by_kind(steps(("a", old_image(curve=curve), result(["X25519"], [CHROME, JAVA]))))
        assert s["library"].action.startswith("Update OpenSSL 3.0.17 in a.tar to 3.5 or later") and s["library"].wave == 1
        assert s["allow"].needs == [s["library"].key] and s["library"].services == ["a"]
        assert s["allow"].setting["groups"] == "X25519MLKEM768:X25519"
    assert s["allow"].action.startswith("Start the server again")
    assert "library" not in by_kind(steps(("a", old_image("3.5.10"), result(["X25519"], [CHROME]))))
    assert "library" not in by_kind(steps(("a", old_image(), result(["X25519MLKEM768"], [CHROME]))))


def test_one_image_behind_two_addresses_is_updated_once():
    from test_contradictions import old_image
    found = steps(("a", old_image(), result(["X25519"], [CHROME])), ("b", old_image(), result(["X25519"], [CHROME], at="127.0.0.1:8444")))
    (s,) = [s for s in found if s.kind == "library"]
    assert s.services == ["a", "b"] and s.unlocks == 2
