from itertools import product

import pytest

from cbomviews.identity import Identity, group_identity
from cbomviews.model import Finding
from cbomviews.rank import WEIGHTS, Facts, Plan, rank

RSA_SIGN = Identity("RSA", "2048", "PKCS1v15", "signature")
X25519 = group_identity("X25519")
FULL = Facts(shelf_life_years=25, trust_years=1, criticality="high", exposure="internet")


def f(identity, view="code", evidence="called", **kw):
    return Finding(view, evidence, identity, "app.py", 3, **kw)


def one(identity, facts=FULL, **kw):
    item, = rank("svc", facts, [f(identity, **kw)])
    return item


def test_key_exchange_and_signatures_go_to_different_queues():
    items = rank("svc", FULL, [f(X25519), f(RSA_SIGN)])
    assert {i.identity.name: i.queue for i in items} == {X25519.name: "key-exchange", RSA_SIGN.name: "signature"}


def test_long_secrets_push_key_exchange_up_but_not_signatures():
    assert one(X25519).score > one(RSA_SIGN).score


def test_rsa_encryption_protects_secrets_so_it_joins_key_exchange():
    item = one(Identity("RSA", "2048", "OAEP", "encryption"))
    assert item.queue == "key-exchange" and "FIPS 203" in item.replacement


def test_signature_replacement_depends_on_how_long_it_is_trusted():
    assert "FIPS 204" in one(RSA_SIGN).replacement
    assert "FIPS 205" in one(RSA_SIGN, Facts(trust_years=20)).replacement


def test_broken_today_goes_to_fix_now():
    assert one(Identity("MD5", None, None, "hash")).queue == "fix-now"


def test_hash_marked_not_for_security_is_not_in_the_backlog():
    assert rank("svc", FULL, [f(Identity("MD5", None, None, "hash"), security_use=False)]) == []


def test_safe_and_post_quantum_algorithms_are_not_in_the_backlog():
    assert rank("svc", FULL, [f(Identity("AES", None, "GCM", "cipher")), f(group_identity("X25519MLKEM768"))]) == []


def test_unused_import_is_not_in_the_backlog():
    assert rank("svc", FULL, [f(Identity("3DES", None, None, "cipher"), evidence="linked", unused=True)]) == []


def test_missing_owner_facts_count_as_worst_case_and_say_so():
    unknown, known = one(X25519, Facts()), one(X25519, Facts(1, 1, "low", "internal"))
    assert unknown.score > known.score
    assert sum(r.startswith("UNKNOWN") for r in unknown.reasons) == 3


def test_every_rank_has_a_reason_and_the_factors_explain_the_score():
    item = one(X25519)
    assert item.reasons
    used = {k: v for k, v in item.factors.items() if v is not None}
    total = sum(WEIGHTS[k] for k in used)
    assert abs(item.score - sum(WEIGHTS[k] * v for k, v in used.items()) / total) < 0.005


def test_weights_can_be_changed():
    quiet = Facts(1, 1, "low", "internal")
    changed = rank("svc", quiet, [f(X25519)], weights={**WEIGHTS, "agility": 0})[0]
    assert changed.score < one(X25519, quiet).score


def test_config_only_is_easier_to_change_than_code():
    assert one(X25519, view="config", evidence="configured").factors["agility"] < one(X25519).factors["agility"]


def test_confidence_rises_with_independent_views_not_with_repeats():
    same = rank("svc", FULL, [f(X25519), f(X25519), f(X25519)])[0]
    two = rank("svc", FULL, [f(X25519), f(X25519, "endpoint", "accepted")])[0]
    assert same.confidence == one(X25519).confidence < two.confidence


def test_certificate_expiry_only_counts_for_certificates():
    key = Identity("RSA", "2048", None, "key")
    item, = rank("svc", FULL, [f(key, "certificate", "present")], cert_days={key: [20]})
    assert item.factors["expiry"] == 1.0 and item.queue == "signature"
    assert one(X25519).factors["expiry"] is None


def test_draft_post_quantum_algorithms_are_queued_for_replacement_by_the_standard():
    item = one(group_identity("X25519Kyber768Draft00"), view="endpoint", evidence="accepted")
    assert item.queue == "key-exchange" and "X25519MLKEM768" in item.replacement
    assert any(r.startswith("PRE-STANDARD") for r in item.reasons)
    assert not any(r.startswith("QUANTUM") for r in item.reasons)
    assert item.score < one(X25519, view="endpoint", evidence="accepted").score


def test_finished_post_quantum_algorithms_are_not_queued():
    assert rank("svc", FULL, [f(group_identity("X25519MLKEM768"))]) == []


def test_a_broken_java_key_gets_a_cipher_as_replacement():
    assert "AES-256" in one(Identity("3DES", None, None, "key")).replacement


# --- tiers: when must it start, and how much does it matter ---
# All of these use a fixed date, the start of 2027, so they do not change as time passes.

PLAN = Plan(now=2027.0)
CRITICAL_SECTOR = Plan(now=2027.0, critical_infrastructure=True)
MD5 = Identity("MD5", None, None, "hash")
RSA_KEY = Identity("RSA", "2048", None, "key")
BIG = dict(criticality="high", exposure="internet")
SMALL = dict(criticality="low", exposure="internal")
YEARS = (0, 1, 2, 3, 5, 7, 10, 15, 25)
LEVELS = ("low", "medium", "high")
REACH = ("internal", "partner", "internet")
VIEWS = ("code", "config", "endpoint")


def item(identity, view="code", plan=PLAN, weights=WEIGHTS, days=None, **facts):
    views = [view] if isinstance(view, str) else view
    found, = rank("svc", Facts(**facts), [f(identity, v) for v in views], weights,
                  None if days is None else {identity: days}, plan)
    return found


def reason(i, code):
    return next((r for r in i.reasons if r.startswith(code + ":")), None)


# Published guidance the tiers must agree with. Sources and pages are in risk-model.md.

@pytest.mark.parametrize("view", VIEWS)
@pytest.mark.parametrize("years", [10, 15, 25])
@pytest.mark.parametrize("criticality,exposure", [("high", e) for e in REACH] + [("medium", "partner"), ("medium", "internet")])
def test_eu_rule_ten_year_secrets_that_matter_are_high_risk(view, years, criticality, exposure):
    assert item(X25519, view, shelf_life_years=years, criticality=criticality, exposure=exposure).tier == 1


def test_eu_rule_signing_that_is_critical_and_slow_to_change_is_high_risk():
    assert item(RSA_SIGN, "code", trust_years=10, criticality="high", exposure="partner").tier == 1


def test_nist_rule_authentication_is_safe_until_a_quantum_computer_exists():
    i = item(RSA_KEY, "certificate", days=[365], trust_years=25, **BIG)
    assert (i.tier, i.timing) == (3, "later")


def test_indian_rule_long_secrets_come_first_even_outside_critical_sectors():
    facts = dict(criticality="medium", exposure="partner")
    assert item(X25519, "config", shelf_life_years=25, **facts).tier < item(X25519, "config", shelf_life_years=1, **facts).tier


def test_indian_dates_ordinary_organisations():
    urgent, normal = item(X25519, shelf_life_years=30, **BIG), item(X25519, "config", shelf_life_years=0, **BIG)
    assert (urgent.tier, urgent.finish_by, normal.tier, normal.finish_by) == (1, 2030, 3, 2033)


def test_indian_dates_critical_infrastructure():
    facts = dict(plan=CRITICAL_SECTOR, **BIG)
    assert item(X25519, "config", shelf_life_years=30, **facts).finish_by == 2028
    assert item(X25519, "config", shelf_life_years=5, **facts).finish_by == 2028        # tier 2 has the same date
    assert item(X25519, "config", shelf_life_years=0, **facts).finish_by == 2029
    assert item(MD5, **facts).finish_by is None


# When it must start.

def test_late_means_late_whichever_estimate_is_right():
    i = item(X25519, "config", shelf_life_years=30, **BIG)
    assert (i.tier, i.timing) == (1, "late")
    assert reason(i, "LATE") == "LATE: data sent today must stay secret until 2057, past 2035"


def test_late_only_if_quantum_computers_come_early_is_planned_next():
    i = item(X25519, "config", shelf_life_years=7, **BIG)
    assert (i.tier, i.timing) == (2, "soon")
    assert reason(i, "LATE-IF-EARLY") == "LATE-IF-EARLY: data sent today must stay secret until 2034, past 2030"


def test_in_time_even_if_quantum_computers_come_early_can_wait():
    i = item(X25519, "config", shelf_life_years=0, **BIG)
    assert (i.tier, i.timing) == (3, "later")
    assert reason(i, "START-BY-2029") == ("START-BY-2029: that is in time even if quantum computers arrive in 2030, "
                                          "and the change takes about 0.5 years")


def test_late_because_of_the_work_and_not_only_because_of_the_secret():
    i = item(RSA_SIGN, trust_years=7, **BIG)
    assert reason(i, "LATE") == "LATE: signatures made after 2028 must still be trusted in 2035, and the change takes about 2 years"


def test_critical_infrastructure_starts_code_changes_now_to_meet_its_2028_date():
    facts = dict(trust_years=0, **BIG)
    assert item(RSA_SIGN, **facts).tier == 3
    i = item(RSA_SIGN, plan=CRITICAL_SECTOR, **facts)
    assert i.tier == 2
    assert reason(i, "DATE-NEAR") == "DATE-NEAR: India's date for urgent work is the end of 2028, and the change takes about 2 years"


def test_a_date_means_the_end_of_that_year():
    """31 December 2029 is almost 2030, so two years of work can still start in 2027."""
    facts = dict(trust_years=0, **BIG)
    assert item(RSA_SIGN, plan=Plan(2027.9, critical_infrastructure=True), **facts).timing == "soon"
    late = item(RSA_SIGN, plan=Plan(2028.1, critical_infrastructure=True), **facts)
    assert reason(late, "LATE") == "LATE: India's date for all work is the end of 2029, and the change takes about 2 years"


def test_the_quantum_estimates_can_be_changed():
    facts = dict(shelf_life_years=7, **BIG)
    assert item(X25519, "config", plan=Plan(2027.0, quantum_early=2030, quantum_late=2032), **facts).tier == 1
    assert item(X25519, "config", plan=Plan(2027.0, quantum_early=2040, quantum_late=2045), **facts).tier == 3


def test_a_certificate_only_has_to_hold_until_it_expires():
    assert item(RSA_KEY, "certificate", days=[365], **BIG).tier == 3
    root = item(RSA_KEY, "certificate", days=[20 * 365], **BIG)
    assert root.tier == 1
    assert reason(root, "LATE") == "LATE: certificates issued today must stay valid until 2047, past 2035"
    assert item(RSA_KEY, "code", trust_years=25, **BIG).tier == 1               # the same key type signing documents


def test_with_two_certificates_the_longest_sets_the_tier_and_the_soonest_sets_the_expiry():
    for days in ([30, 20 * 365], [20 * 365, 30]):
        i = item(RSA_KEY, "certificate", days=days, **BIG)
        assert i.tier == 1 and i.factors["expiry"] == 1.0
        assert reason(i, "CERT-EXPIRY") == "CERT-EXPIRY: 30 days left, so renewal is a chance to change it"


def test_a_short_lived_certificate_is_not_told_to_use_the_long_term_signature():
    assert item(RSA_KEY, "certificate", days=[365], trust_years=25, **BIG).replacement == "ML-DSA (FIPS 204)"
    assert "SLH-DSA" in item(RSA_KEY, "certificate", days=[20 * 365], **BIG).replacement


def test_cryptography_broken_today_is_never_put_off():
    assert item(MD5, shelf_life_years=0, **BIG).tier == 1
    assert item(MD5, shelf_life_years=0, **SMALL).tier == 2


def test_a_draft_post_quantum_algorithm_is_planned_next_and_not_an_emergency():
    assert item(group_identity("X25519Kyber768Draft00"), "endpoint", shelf_life_years=30, **BIG).tier == 2


# How much it matters.

def test_which_services_matter_enough_for_tier_1():
    matters = {(c, e) for c, e in product(LEVELS, REACH)
               if item(X25519, shelf_life_years=30, criticality=c, exposure=e).tier == 1}
    assert matters == {("high", e) for e in REACH} | {("medium", "partner"), ("medium", "internet")}


def test_the_reasons_say_how_much_it_matters():
    assert "HIGH-IMPACT: high criticality, internal only" in item(X25519, criticality="high", exposure="internal").reasons
    assert "LOWER-IMPACT: low criticality, reachable from the internet" in item(X25519, criticality="low", exposure="internet").reasons
    assert "HIGH-IMPACT: unknown criticality, unknown exposure" in item(X25519).reasons


def test_important_but_not_urgent_and_urgent_but_not_important_both_stay_out_of_tier_1():
    assert item(X25519, "config", shelf_life_years=0, **BIG).tier == 3
    assert item(X25519, "config", shelf_life_years=30, **SMALL).tier == 2
    assert item(X25519, "config", shelf_life_years=7, **SMALL).tier == 3


# Missing facts.

def test_missing_facts_show_the_worst_tier_the_best_tier_and_what_to_ask():
    i = item(X25519)
    assert (i.tier, i.best_tier, i.missing) == (1, 3, ["shelf_life_years", "criticality", "exposure"])
    half = item(X25519, shelf_life_years=30)
    assert (half.tier, half.best_tier, half.missing) == (1, 2, ["criticality", "exposure"])
    assert item(X25519, shelf_life_years=30, **BIG).missing == []


def test_only_facts_that_are_used_are_asked_for():
    assert "trust_years" not in item(RSA_KEY, "certificate", days=[365], **BIG).missing
    assert item(MD5).missing == item(MD5, "endpoint").missing == ["criticality", "exposure"]


def test_not_knowing_where_it_is_set_counts_as_the_slowest_change():
    i = item(X25519, "endpoint", shelf_life_years=7, **BIG)
    assert (i.tier, i.best_tier, i.missing) == (1, 2, ["where it is set"])
    assert reason(i, "LATE").endswith("and the change may take 2 years, because we cannot see where it is set")


# Fairness: these hold for every combination, not for chosen examples.

GRID = [dict(shelf_life_years=y, trust_years=y, criticality=c, exposure=e) for y, c, e in product(YEARS, LEVELS, REACH)]
both_queues = pytest.mark.parametrize("identity", [X25519, RSA_SIGN], ids=["key-exchange", "signature"])
every_view = pytest.mark.parametrize("view", VIEWS)
both_sectors = pytest.mark.parametrize("plan", [PLAN, CRITICAL_SECTOR], ids=["ordinary", "critical"])


@both_queues
@every_view
@both_sectors
def test_a_worse_fact_never_makes_an_item_less_urgent(identity, view, plan):
    years = "shelf_life_years" if identity is X25519 else "trust_years"
    for facts in GRID:
        here = item(identity, view, plan, **facts)
        for name, steps in ((years, YEARS), ("criticality", LEVELS), ("exposure", REACH)):
            for worse in steps[steps.index(facts[name]) + 1:]:
                there = item(identity, view, plan, **{**facts, name: worse})
                assert there.tier <= here.tier and there.score >= here.score


@both_queues
@every_view
def test_not_answering_never_looks_better_than_answering(identity, view):
    for facts in GRID:
        for name in facts:
            assert item(identity, view, **{**facts, name: None}).tier <= item(identity, view, **facts).tier


@both_queues
def test_not_knowing_where_it_is_set_never_looks_better_than_knowing(identity):
    for facts in GRID:
        unseen, seen = item(identity, "endpoint", **facts), [item(identity, v, **facts) for v in ("code", "config")]
        assert unseen.tier <= min(i.tier for i in seen) and unseen.score >= max(i.score for i in seen)


@both_queues
@every_view
def test_critical_infrastructure_is_never_less_urgent(identity, view):
    for facts in GRID:
        ours, theirs = item(identity, view, CRITICAL_SECTOR, **facts), item(identity, view, PLAN, **facts)
        assert ours.tier <= theirs.tier and ours.finish_by < theirs.finish_by


def test_the_same_facts_give_the_same_tier_whatever_the_name_algorithm_or_order():
    others = [group_identity("secp256r1"), group_identity("x448"), Identity("DH", None, None, "key-exchange")]
    for facts in GRID:
        assert {item(i, **facts).tier for i in others} == {item(X25519, **facts).tier}
    found = [f(X25519), f(RSA_SIGN), f(MD5)]
    one_way, other_way = (rank(n, FULL, order, plan=PLAN) for n, order in (("a", found), ("zzz", found[::-1] * 3)))
    assert [(i.identity, i.tier, i.score) for i in one_way] == [(i.identity, i.tier, i.score) for i in other_way]


@both_queues
@pytest.mark.parametrize("view", ["code", "config"])
def test_every_tier_can_be_reached(identity, view):
    assert {item(identity, view, **facts).tier for facts in GRID} == {1, 2, 3}


@every_view
def test_changing_a_weight_by_a_fifth_never_moves_an_item_two_tiers(view):
    for less, more in (("exposure", "criticality"), ("criticality", "exposure")):
        changed = {**WEIGHTS, less: WEIGHTS[less] * .8, more: WEIGHTS[more] * 1.2}
        assert all(abs(item(X25519, view, weights=changed, **facts).tier - item(X25519, view, **facts).tier) < 2 for facts in GRID)
        for level, reach in (("high", "internal"), ("medium", "partner")):          # stay in tier 1
            assert item(X25519, view, weights=changed, shelf_life_years=30, criticality=level, exposure=reach).tier == 1
