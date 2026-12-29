import json

import pytest

from cbomviews.__main__ import main
from cbomviews.changes import compare


def scan(items=(), contradictions=(), answered=("127.0.0.1:1",), silent=()):
    return {
        "items": [{"key": k, "tier": t, "score": s, "factors": f} for k, t, s, f in items],
        "contradictions": [{"key": f"{c}|{e}", "endpoint": e} for c, e in contradictions],
        "endpoints": {**{a: "answered" for a in answered}, **{a: "no answer" for a in silent}},
    }


def test_nothing_changed():
    s = scan([("a", 1, .9, {})], [("hidden-fallback", "127.0.0.1:1")])
    assert not any(compare(s, s).values())


def test_added_and_removed_items():
    d = compare(scan([("a", 1, .9, {})]), scan([("b", 2, .5, {})]))
    assert (d["added"], d["removed"]) == (["b"], ["a"])


def test_moved_priority_says_which_factor_moved_it():
    d = compare(scan([("a", 3, .4, {"exposure": .3, "quantum": 1})]), scan([("a", 1, .8, {"exposure": 1, "quantum": 1})]))
    assert d["moved"] == [{"key": "a", "from": 3, "to": 1, "why": ["exposure 0.3 -> 1"]}]


def test_contradiction_opened_and_closed():
    e = "127.0.0.1:1"
    d = compare(scan(contradictions=[("x", e)]), scan(contradictions=[("y", e)]))
    assert (d["opened"], d["closed"]) == ([f"y|{e}"], [f"x|{e}"])


def test_silent_endpoint_never_closes_a_contradiction():
    e = "127.0.0.1:1"
    d = compare(scan(contradictions=[("x", e)]), scan(answered=(), silent=(e,)))
    assert (d["closed"], d["unconfirmed"]) == ([], [f"x|{e}"])


def test_endpoint_dropped_from_the_estate_never_closes_a_contradiction():
    e = "127.0.0.1:1"
    d = compare(scan(contradictions=[("x", e)]), scan(answered=()))
    assert d["unconfirmed"] == [f"x|{e}"]


def test_dormant_finding_has_no_endpoint_and_can_close():
    assert compare(scan(contradictions=[("dormant", None)]), scan())["closed"] == ["dormant|None"]


def test_backlog_item_seen_only_at_a_silent_endpoint_is_unconfirmed_not_removed():
    e = "127.0.0.1:1"
    old = scan([("gw|X25519", 1, .9, {})])
    old["items"][0]["where"] = [e]
    d = compare(old, scan(answered=(), silent=(e,)))
    assert (d["removed"], d["unconfirmed"]) == ([], ["gw|X25519"])


def test_backlog_item_also_seen_in_code_is_removed_only_if_its_endpoint_answered():
    e = "127.0.0.1:1"
    old = scan([("a|X25519", 1, .9, {})])
    old["items"][0]["where"] = ["app.py:3", e]
    assert compare(old, scan())["removed"] == ["a|X25519"]
    assert compare(old, scan(answered=(), silent=(e,)))["unconfirmed"] == ["a|X25519"]


def test_a_priority_that_moved_because_time_passed_says_so():
    old, new = scan([("a", 2, .8, {"exposure": 1})]), scan([("a", 1, .8, {"exposure": 1})])
    old["items"][0]["timing"], new["items"][0]["timing"] = "soon", "late"
    assert compare(old, new)["moved"][0]["why"] == ["timing soon -> late"]


def test_a_priority_that_moved_because_the_plan_was_edited_says_so():
    old, new = scan([("a", 2, .8, {})]), scan([("a", 1, .8, {})])
    old["plan"], new["plan"] = {"quantum_early": 2030}, {"quantum_early": 2028}
    assert compare(old, new)["moved"][0]["why"] == ["the planning years changed"]


def test_a_client_problem_is_not_closed_by_no_longer_asking_that_client():
    e = "127.0.0.1:1"
    def with_clients(contradictions, *names):
        s = scan(contradictions=contradictions)
        s["routes"] = [{"endpoint": e, "clients": [{"client": n, "result": "classical"} for n in names]}]
        return s
    old = with_clients([("silent-downgrade", e)], "browser", "java")
    old["contradictions"][0]["type"] = "silent-downgrade"
    assert compare(old, with_clients([], "browser", "java"))["closed"] == [f"silent-downgrade|{e}"]
    d = compare(old, with_clients([], "java"))
    assert (d["closed"], d["unconfirmed"]) == ([], [f"silent-downgrade|{e}"])


def live(contradictions=(), accepts=("ECDH-X25519 key-exchange",), **clients):
    e = "127.0.0.1:1"
    return {**scan(), "contradictions": [{"key": f"{t}|{e}", "type": t, "endpoint": e, "service": "pay", "declared": d} for t, d in contradictions],
            "routes": [{"endpoint": e, "service": "pay", "accepts": list(accepts), "clients": [{"client": n, "result": r} for n, r in clients.items()]}]}


def test_a_change_that_locks_a_client_out_is_reported():
    d = compare(live(java="classical", chrome="classical"), live(java="refused", chrome="post-quantum"))
    assert d["locked_out"] == ["java can no longer connect to pay (127.0.0.1:1)"]
    assert compare(live(java="refused"), live(java="refused"))["locked_out"] == []


BOTH = ("ECDH-X25519 key-exchange", "X25519MLKEM768 key-exchange")


@pytest.mark.parametrize("before", [[], [("blocked-upgrade", None)]])
def test_adding_post_quantum_beside_classical_is_progress_and_not_a_new_problem(before):
    d = compare(live(before), live([("open-fallback", "yes")], BOTH))
    assert d["progress"] == ["pay (127.0.0.1:1) was classical only and now accepts post-quantum too; the next step is to close classical"]
    assert d["opened"] == [] and d["closed"] == [f"{t}|127.0.0.1:1" for t, _ in before]


@pytest.mark.parametrize("accepted,kind,declared", [
    (("ECDH-X25519 key-exchange",), "hidden-fallback", "no"),       # nobody wrote it down
    (("X25519MLKEM768 key-exchange",), "open-fallback", "yes"),     # it was post-quantum only, so this is a step back
    ((), "open-fallback", "yes"),                                   # we do not know what it accepted before
])
def test_every_other_new_fallback_is_a_problem(accepted, kind, declared):
    d = compare(live(accepts=accepted), live([(kind, declared)], BOTH))
    assert d["progress"] == [] and d["opened"] == [f"{kind}|127.0.0.1:1"]


def test_protected_connections_are_counted():
    d = compare(live(java="classical", chrome="classical"), live(java="classical", chrome="post-quantum"))
    assert d["protected"] == {"before": 0, "after": 1, "of": 2}
    assert compare(scan(), scan())["protected"] is None


def test_a_client_without_a_clear_answer_is_not_counted():
    d = compare(live(java="unclear", chrome="classical"), live(java="refused", chrome="classical"))
    assert d["locked_out"] == [] and d["protected"] == {"before": 0, "after": 0, "of": 1}


def test_the_ci_step_fails_if_only_a_client_was_locked_out(tmp_path, capsys):
    old, new = tmp_path / "old.json", tmp_path / "new.json"
    old.write_text(json.dumps(live(java="classical")))
    new.write_text(json.dumps(live(java="refused")))
    assert main(["diff", str(old), str(new), "--fail-on-new"]) == 1
    assert "LOCKED OUT: java" in capsys.readouterr().out
    assert main(["diff", str(old), str(old), "--fail-on-new"]) == 0
