import re

import pytest

from cbomviews.dashboard import to_html

NOW = "2026-12-29T10:00:00+00:00"
PQ, OLD = "X25519MLKEM768 key-exchange", "ECDH-X25519 key-exchange"


@pytest.fixture
def scan():
    return {
        "scanned_at": NOW, "weights": {"quantum": .25}, "plan": {"quantum_early": 2030, "quantum_late": 2035, "critical_infrastructure": False},
        "services": [{"name": "pay", "data_class": "card data", "endpoints": ["127.0.0.1:1"], "assets": ["ECDH-X25519 key-exchange"]}],
        "routes": [{"endpoint": "127.0.0.1:1", "sni": None, "service": "pay", "config": "nginx.conf:3", "basis": ["a", "b"],
                    "certificates": ["ff00"], "governed_by": None, "code_asks": [PQ], "config_allows": [OLD], "config_ignored": [],
                    "accepts": [OLD], "clients": [{"client": "browser", "result": "classical", "group": OLD, "detail": ""},
                                                  {"client": "java", "result": "classical", "group": OLD, "detail": ""}]}],
        "clients": [{"name": "browser", "offers": [OLD, PQ], "post_quantum": True, "checks_ml_dsa": True},
                    {"name": "java", "offers": [OLD], "post_quantum": False, "checks_ml_dsa": False}],
        "steps": [{"key": "a", "kind": "allow", "action": "Add the hybrid group", "where": ["nginx.conf:3"], "services": ["pay"], "needs": [],
                   "closes": ["c"], "note": "Needs OpenSSL 3.5", "setting": None, "tier": 1, "wave": 1, "unlocks": 1},
                  {"key": "b", "kind": "close", "action": "Remove classical", "where": ["nginx.conf:3"], "services": ["pay"], "needs": ["a"],
                   "closes": ["k"], "note": "", "setting": None, "tier": 1, "wave": 2, "unlocks": 0}],
        "endpoints": {"127.0.0.1:1": "answered"},
        "items": [{"key": "k", "service": "pay", "name": "ECDH-X25519 key-exchange", "queue": "key-exchange", "tier": 1, "score": .9,
                   "best_tier": 3, "missing": ["exposure"], "timing": "late", "finish_by": 2030, "confidence": .75, "reasons": ["QUANTUM: broken"], "factors": {}, "replacement": "Hybrid", "views": ["code"],
                   "where": ["app.py:3"]}],
        "contradictions": [{"key": "c", "type": "blocked-upgrade", "service": "pay", "endpoint": "127.0.0.1:1",
                            "summary": "is requested but refused", "declared": None, "evidence": ["app.py:3 asks"], "fix": "Fix the proxy"}],
        "assets": [
            {"name": "ECDH-X25519 key-exchange", "resolved": True, "quantum_vulnerable": True, "post_quantum": False, "confidence": .75,
             "occurrences": [{"service": "pay", "view": "code", "evidence": "called", "file": "app.py", "line": 3, "symbol": "f"}]},
            {"name": "SHA-256 hash", "resolved": True, "quantum_vulnerable": False, "post_quantum": False, "confidence": .5, "occurrences": []},
            {"name": "unresolved(x) hash", "resolved": False, "quantum_vulnerable": None, "post_quantum": False, "confidence": .3,
             "occurrences": []}],
        "certificates": [
            {"file": "a.pem", "subject": "CN=a", "key": "RSA-2048 key", "fingerprint": "ff00", "not_after": "2027-01-10T00:00:00+00:00"},
            {"file": "b.pem", "subject": "CN=b", "key": "RSA-2048 key", "fingerprint": "ff01", "not_after": "2028-01-10T00:00:00+00:00"}],
        "gaps": ["main.go: go source is not scanned"],
    }


def card(html, label):
    return int(re.search(rf'<b>(\d+)</b><span>{re.escape(label)}</span>', html)[1])


def test_every_number_on_a_card_is_counted_from_the_scan(scan):
    html = to_html(scan)
    assert card(html, "contradictions") == 1
    assert card(html, "quantum-vulnerable algorithms") == 1
    assert card(html, "algorithms found") == 3
    assert card(html, "certificates expiring in 90 days") == 1
    assert card(html, "things not covered") == 1


def test_unknown_is_shown_as_unknown_and_not_as_safe(scan):
    row = re.search(r"<tr[^>]*>(?:(?!</tr>).)*unresolved\(x\).*?</tr>", to_html(scan), re.S)[0]
    assert "Not resolved" in row and "Not affected" not in row


def test_contradictions_backlog_links_and_gaps_are_all_there(scan):
    html = to_html(scan)
    for text in ("Fix the proxy", "app.py:3 asks", "QUANTUM: broken", "Hybrid", "card data", "nginx.conf:3", "CN=a", "main.go"):
        assert text in html


def test_text_from_scanned_files_cannot_inject_html(scan):
    scan["gaps"].append("<script>alert(1)</script>")
    scan["services"][0]["name"] = scan["items"][0]["service"] = '"><img src=x onerror=alert(1)>'
    html = to_html(scan)
    assert "<script>alert" not in html and "<img" not in html


def test_page_loads_nothing_from_the_internet(scan):
    assert not re.search(r"""(src|href)\s*=\s*["']?(?!#)[^"'#]|@import|url\(|https?://""", to_html(scan))


def test_a_tier_that_rests_on_missing_facts_is_marked(scan):
    html = to_html(scan)
    assert "could be 3" in html and "exposure" in html
    scan["items"][0].update(best_tier=1, missing=[])
    assert "find out:" not in to_html(scan) and "could be 1" not in to_html(scan)


def test_the_backlog_shows_the_finish_date_and_the_assumed_years(scan):
    html = to_html(scan)
    assert "India&#x27;s date: end of 2030" in html and "between 2030 and 2035" in html
    scan["items"][0]["finish_by"] = None
    assert "India&#x27;s date" not in to_html(scan)


# The path from code to client, one row per service and endpoint.

def path_row(html, service="pay"):
    table = re.search(r'<table class="path">.*?</table>', html, re.S)[0]
    row = next(r for r in re.findall(r"<tr[^>]*>.*?</tr>", table, re.S) if f">{service}<" in r)
    return re.findall(r'data-state="([a-z-]+)"', row), row


def test_the_path_breaks_where_post_quantum_is_lost(scan):
    states, row = path_row(to_html(scan))
    assert states == ["pq", "old", "old", "old", "old"]             # code, configuration, endpoint, two clients
    assert row.count('class="cut"') == 1 and row.index('class="cut"') < row.index("nginx.conf:3")
    assert "Blocked upgrade" in row


def test_the_path_can_break_at_the_last_step(scan):
    scan["routes"][0].update(config_allows=[OLD, PQ], accepts=[OLD, PQ])
    states, row = path_row(to_html(scan))
    assert states == ["pq", "both", "both", "old", "old"] and row.count('class="cut"') == 1


def test_no_break_when_every_able_client_gets_it(scan):
    scan["routes"][0].update(config_allows=[OLD, PQ], accepts=[OLD, PQ])
    scan["routes"][0]["clients"][0].update(result="post-quantum", group=PQ)
    states, row = path_row(to_html(scan))
    assert states[-2:] == ["pq", "old"] and 'class="cut"' not in row


def test_a_setting_without_effect_is_shown_as_such(scan):
    scan["routes"][0].update(code_asks=[], config_ignored=[PQ], governed_by="nginx.conf:1")
    states, row = path_row(to_html(scan))
    assert states[:3] == ["unset", "ignored", "old"] and row.count('class="cut"') == 1 and "nginx.conf:1" in row


def test_no_answer_is_not_shown_as_a_break(scan):
    scan["routes"][0].update(accepts=[], clients=[])
    scan["endpoints"]["127.0.0.1:1"] = "no answer"
    states, row = path_row(to_html(scan))
    assert states == ["pq", "old", "unknown"]
    assert "No answer" in row


def words(html):
    return re.sub(r"<[^>]+>", "", html)


def test_code_is_not_called_unset_where_it_was_never_read(scan):
    assert "Not read" not in to_html(scan)
    scan["routes"][0].update(protocol="SSH", code_asks=[])
    assert "Not read" in to_html(scan)


def test_the_headline_is_counted_from_the_scan(scan):
    assert "1 of 1 services loses post-quantum" in words(to_html(scan))
    assert "0 of 2 connections are post-quantum today, and 1 could be without cutting anyone off" in to_html(scan)
    scan["routes"][0].update(config_allows=[OLD, PQ], accepts=[OLD, PQ])
    scan["routes"][0]["clients"][0].update(result="post-quantum", group=PQ)
    assert "Post-quantum reaches every client that supports it" in words(to_html(scan))
    scan["clients"] = scan["routes"][0]["clients"] = []
    html = to_html(scan)
    assert "reaches every client" not in html and "No clients are recorded" in html


def test_an_endpoint_without_an_answer_is_never_counted_as_fine(scan):
    scan["routes"][0].update(code_asks=[], config_allows=[PQ], accepts=[], clients=[])
    scan["endpoints"]["127.0.0.1:1"] = "no answer"
    assert "reaches every client" not in to_html(scan)


def test_every_client_is_named_in_words_and_not_only_by_colour(scan):
    _, row = path_row(to_html(scan))
    assert "browser: classical" in row and "java: classical" in row


def test_the_plan_shows_what_has_to_wait_for_what(scan):
    html = to_html(scan)
    first, second = html.index("Add the hybrid group"), html.index("Remove classical")
    assert first < second and "after step 1" in html[second:second + 400] and "Needs OpenSSL 3.5" in html


def test_refused_clients_are_mentioned_even_if_nothing_disagrees(scan):
    scan["contradictions"] = []
    scan["routes"][0]["clients"][1]["result"] = "refused"
    assert "Refuses 1 of 2 clients" in path_row(to_html(scan))[1]


def test_a_good_headline_needs_an_answer_from_every_endpoint(scan):
    scan["routes"][0].update(config_allows=[OLD, PQ], accepts=[OLD, PQ])
    scan["routes"][0]["clients"][0].update(result="post-quantum", group=PQ)
    scan["routes"].append({**scan["routes"][0], "endpoint": "127.0.0.1:2", "service": "old", "accepts": [], "clients": []})
    scan["endpoints"]["127.0.0.1:2"] = "no answer"
    assert "reaches every client" not in to_html(scan) and "1\u00a0endpoint gave no answer" in to_html(scan)


def test_a_fallback_that_the_configuration_declares_is_not_counted_as_a_contradiction(scan):
    """It is unfinished work. Counting it would make a good migration step look like a new problem."""
    scan["contradictions"].append({**scan["contradictions"][0], "key": "o", "type": "open-fallback", "declared": "yes", "summary": "still accepts classical"})
    html = to_html(scan)
    assert card(html, "contradictions") == 1 and card(html, "fallbacks still open") == 1
    assert html.index("still accepts classical".capitalize()) > html.index("<h2>Fallbacks still open</h2>")


def test_the_graph_is_in_the_page_and_safe(scan):
    import json
    scan["source_libraries"] = [{"service": "pay", "name": "</script><script>alert(2)</script>", "file": "app.py", "line": 1}]
    html = to_html(scan)
    assert "<script>alert(2)" not in html
    graph = json.loads(re.search(r'<script type="application/json" id="graph-data">(.*?)</script>', html, re.S)[1])
    assert {"service:pay", "data:card data", "endpoint:127.0.0.1:1", "library:</script><script>alert(2)</script>"} <= {n["id"] for n in graph["nodes"]}
    options = re.search(r'<select id="focus">(.*?)</select>', html, re.S)[1]
    assert options.count("<optgroup") == len({n["kind"] for n in graph["nodes"]}) and options.count("<option") == len(graph["nodes"])
    assert re.search(r'<option value="service:pay" selected>', options)


def test_a_scan_with_nothing_in_it_has_no_graph(scan):
    for name in ("services", "routes", "items", "contradictions", "assets", "certificates", "steps"):
        scan[name] = []
    assert 'id="focus"' not in to_html(scan)
