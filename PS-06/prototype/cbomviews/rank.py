"""TEAM-OWNED CORE (PS-06: "the risk model").

Two queues, because the two quantum threats differ. Recorded traffic can be
decrypted later, so key exchange depends on how long data must stay secret.
Signatures depend on how long they must be trusted. Anything already breakable
today skips the queues and goes to "fix-now".

A tier answers "when must this start?" and comes from two questions:

    Is it late?      Mosca's rule: years it must hold + years the change takes > years left.
                     "Years left" is not known, so it is asked twice, for an early and a
                     late estimate of when quantum computers arrive. India's dates count too.
    Does it matter?  the weighted mean of exposure and criticality is at least HIGH_IMPACT

    tier 1 = late whichever estimate is right, and it matters.
    tier 2 = late whichever estimate is right but matters less, or
             late only if quantum computers come early, and it matters.
    tier 3 = the rest.

Being important never makes up for not being urgent, which is what a plain
weighted sum gets wrong. The score only orders items inside a tier.
The evidence for each number, and which ones are only judgement, is in ../risk-model.md.
"""
import math
from dataclasses import dataclass, replace

WEIGHTS = {"quantum": .25, "lifetime": .20, "exposure": .15, "criticality": .20, "expiry": .05, "agility": .15}
HIGH_IMPACT = .59       # true for high criticality, and for medium if partners or the internet can reach it
WORK_YEARS = {"config": .5, "certificate": 1, "keystore": 1, "code": 2, "binary": 2}        # how long a change takes, by where the choice is made
INDIA = {False: (2030, 2033), True: (2028, 2029)}   # critical infrastructure? -> end of (year for urgent work, year for all work)
EXPOSURE = {"internet": 1.0, "partner": .7, "internal": .3}
CRITICALITY = {"high": 1.0, "medium": .6, "low": .2}
LONG_YEARS = 10
CONFIDENCE = {1: .5, 2: .75}                    # by number of independent views; 3 or more gives .9


@dataclass(frozen=True)
class Facts:
    """What only the owner of the service can tell us."""
    shelf_life_years: float | None = None
    trust_years: float | None = None
    criticality: str | None = None
    exposure: str | None = None


@dataclass(frozen=True)
class Plan:
    """The years everything is measured against."""
    now: float                              # as a year, so 1 July 2027 is 2027.5
    quantum_early: float = 2030             # RSA and elliptic curves may be broken from this year on
    quantum_late: float = 2035
    critical_infrastructure: bool = False   # India gives critical infrastructure earlier dates


TIER_MEANING = {1: "start now", 2: "plan it next", 3: "change it at the next normal update"}
BEST_CASE = {"shelf_life_years": 0, "trust_years": 0, "criticality": "low", "exposure": "internal"}


@dataclass
class Item:
    service: str
    identity: object
    queue: str
    score: float
    tier: int
    factors: dict
    reasons: list
    replacement: str
    confidence: float
    views: list
    where: list
    timing: str                     # late | soon (late if quantum computers come early) | later
    best_tier: int                  # the tier if every missing fact turned out well
    missing: list                   # what we do not know and could matter
    finish_by: int | None           # India's date for this work, the end of that year; None means now

    @property
    def key(self):
        return f"{self.service}|{self.identity.name}"


def _queue(identity):
    if identity.classically_broken:
        return "fix-now"
    if identity.pre_standard:
        return "signature" if identity.function == "signature" else "key-exchange"
    if not identity.quantum_vulnerable:
        return None
    # A bare key found in a certificate signs handshakes; RSA encryption protects secrets.
    return "signature" if identity.function in ("signature", "key") else "key-exchange"


def _replacement(identity, queue, years):
    if queue == "fix-now":
        if "password protection" in (identity.scheme or ""):
            return "A PKCS#12 keystore locked with AES-256"
        if identity.function == "hash":
            return "SHA-256 or stronger"
        if identity.function == "cipher" or identity.family in ("DES", "3DES", "RC2", "RC4"):
            return "AES-256 in GCM mode"
        return "Replace now; go straight to a post-quantum choice instead of a larger key"
    if queue == "key-exchange":
        return "Hybrid X25519MLKEM768 (ML-KEM, FIPS 203)"
    if years is not None and years >= LONG_YEARS:
        return "SLH-DSA (FIPS 205) or ML-DSA (FIPS 204), because it must be trusted for a long time"
    return "ML-DSA (FIPS 204)"


def _owner_fact(value, table, label, reasons):
    if value is None:
        reasons.append(f"UNKNOWN-{label}: not supplied, so the worst case is assumed")
        return 1.0
    return table[value]


def _holds_for(queue, facts, findings, days):
    """(years this must hold, the owner fact it came from). A TLS certificate only signs live
    handshakes, so it has to hold until it expires and not for as long as the service's documents."""
    if days and all(f.view == "certificate" for f in findings):
        return max(max(days), 0) / 365, None
    fact = "trust_years" if queue == "signature" else "shelf_life_years"
    return getattr(facts, fact), fact


def _work(findings):
    """Years the change takes, or None if nothing we read shows where the choice is made."""
    return max((WORK_YEARS[f.view] for f in findings if f.view in WORK_YEARS), default=None)


def _timing(identity, queue, years, fact, work, plan):
    """Return (late | soon | later, the reason in words)."""
    if queue == "fix-now":
        return "late", None
    if identity.pre_standard:
        return "soon", None
    held = math.inf if years is None else years
    if work is None:
        work = max(WORK_YEARS.values())
        takes = f"and the change may take {work:g} years, because we cannot see where it is set"
    else:
        takes = f"and the change takes about {work:g} year{'s' * (work != 1)}"
    made, still, must = (("certificates issued", "valid", "stay valid") if fact is None else
                         ("signatures made", "trusted", "be trusted") if queue == "signature" else
                         ("data sent", "secret", "stay secret"))

    def last_start(quantum_year, india):            # a date in India's plan means the end of that year
        return min(quantum_year - held, india + 1) - work

    def why(quantum_year, india):
        safe_until = quantum_year - held
        if years is None:
            return "how long it must hold is not known"
        if safe_until > india + 1:
            return f"India's date for {'urgent' if india == urgent_by else 'all'} work is the end of {india}, {takes}"
        if safe_until <= plan.now:
            return f"{made} today must {must} until {plan.now + years:.0f}, past {quantum_year:g}"
        return f"{made} after {safe_until:.0f} must still be {still} in {quantum_year:g}, {takes}"

    urgent_by, all_by = INDIA[plan.critical_infrastructure]
    late, early = (plan.quantum_late, all_by), (plan.quantum_early, urgent_by)
    if last_start(*late) <= plan.now:
        return "late", f"LATE: {why(*late)}"
    by_date = plan.quantum_early - held > urgent_by + 1
    if last_start(*early) <= plan.now:
        return "soon", f"{'DATE-NEAR' if by_date else 'LATE-IF-EARLY'}: {why(*early)}"
    in_time = why(*early) if by_date else f"that is in time even if quantum computers arrive in {plan.quantum_early:g}, {takes}"
    return "later", f"START-BY-{math.floor(last_start(*early))}: {in_time}"


def _finish_by(queue, tier, plan):
    """India's plan: urgent work first, then everything. For critical infrastructure tier 2 counts as urgent too."""
    urgent_by, all_by = INDIA[plan.critical_infrastructure]
    if queue == "fix-now":
        return None
    return urgent_by if tier <= (2 if plan.critical_infrastructure else 1) else all_by


def _impact(facts, factors, weights):
    """(does it matter enough for tier 1, the reason in words)."""
    total = weights["exposure"] + weights["criticality"]
    impact = sum(weights[k] * factors[k] for k in ("exposure", "criticality")) / total if total else 1.0
    matters = impact >= HIGH_IMPACT
    reach = {"internet": "reachable from the internet", "partner": "reachable from partners", "internal": "internal only"}
    return matters, (f"{'HIGH' if matters else 'LOWER'}-IMPACT: {facts.criticality or 'unknown'} criticality, "
                     f"{reach.get(facts.exposure, 'unknown exposure')}")


def _tier(timing, matters):
    if timing == "late":
        return 1 if matters else 2
    return 2 if timing == "soon" and matters else 3


def _factors(identity, queue, facts, findings, days):
    reasons = []
    if queue == "fix-now":
        reasons.append("BROKEN-TODAY: breakable without a quantum computer")
    elif identity.pre_standard:
        reasons.append("PRE-STANDARD: a draft or candidate, not a finished NIST standard")
    else:
        reasons.append("QUANTUM: broken by Shor's algorithm")
    years, _ = _holds_for(queue, facts, findings, days)
    if years is None:
        lifetime = 1.0
        reasons.append(f"UNKNOWN-{'TRUST' if queue == 'signature' else 'SHELF-LIFE'}: not supplied, so the worst case is assumed")
    else:
        lifetime = min(years / LONG_YEARS, 1.0)
    exposure = _owner_fact(facts.exposure, EXPOSURE, "EXPOSURE", reasons)
    criticality = _owner_fact(facts.criticality, CRITICALITY, "CRITICALITY", reasons)
    slowest = max(WORK_YEARS.values())
    agility = (_work(findings) or slowest) / slowest
    called = [f for f in findings if f.view == "code"]
    if called:
        reasons.append(f"HARD-CODED: {called[0].where}")
    expiry = None
    if days:
        soonest = min(days)
        expiry = 1.0 if soonest <= 90 else .5 if soonest <= 365 else .1
        reasons += [f"CERT-EXPIRY: {soonest} days left, so renewal is a chance to change it"] if soonest <= 90 else []
    return {"quantum": 0.0 if identity.pre_standard else 1.0, "lifetime": lifetime, "exposure": exposure, "criticality": criticality,
            "expiry": expiry, "agility": agility}, reasons


def rank(service, facts, findings, weights=WEIGHTS, cert_days=None, plan=Plan(2027.0)):
    """Group findings by identity and rank them. Factors that do not apply are left out of the average.
    cert_days gives, for each key type, the days left on every certificate that uses it."""
    groups = {}
    for f in findings:
        if f.security_use and not f.unused:
            groups.setdefault(f.identity, []).append(f)
    items = []
    for identity, seen in groups.items():
        queue = _queue(identity)
        if not queue:
            continue
        days = (cert_days or {}).get(identity)
        dated = queue != "fix-now" and not identity.pre_standard        # only these depend on years

        def place(known, work):
            factors, reasons = _factors(identity, queue, known, seen, days)
            timing, why = _timing(identity, queue, *_holds_for(queue, known, seen, days), work, plan)
            matters, impact = _impact(known, factors, weights)
            return factors, reasons[:1] + ([why] if why else []) + [impact] + reasons[1:], timing, _tier(timing, matters)

        years, fact = _holds_for(queue, facts, seen, days)
        work = _work(seen)
        factors, reasons, timing, tier = place(facts, work)
        unknown = [n for n in ([fact] if fact and dated else []) + ["criticality", "exposure"] if getattr(facts, n) is None]
        best_tier = place(replace(facts, **{n: BEST_CASE[n] for n in unknown}), work or min(WORK_YEARS.values()))[3]
        used = {k: v for k, v in factors.items() if v is not None}
        score = sum(weights[k] * v for k, v in used.items()) / (sum(weights[k] for k in used) or 1)
        items.append(Item(
            service, identity, queue, round(score, 3), tier, factors, reasons, _replacement(identity, queue, years),
            confidence(seen), sorted({f.view for f in seen}), list(dict.fromkeys(f.where for f in seen)), timing, best_tier,
            unknown + (["where it is set"] if work is None and dated else []), _finish_by(queue, tier, plan)))
    order = {"fix-now": 0, "key-exchange": 1, "signature": 2}
    return sorted(items, key=lambda i: (order[i.queue], i.tier, -i.score, i.identity.name))


def confidence(findings):
    """More independent views, more confidence. Repeats inside one view add nothing."""
    if not findings[0].identity.resolved:
        return .3
    return CONFIDENCE.get(len({f.view for f in findings}), .9)
