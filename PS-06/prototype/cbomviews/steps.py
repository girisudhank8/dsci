"""TEAM-OWNED CORE: the order in which to change things.

The backlog says what is urgent. This says what can be done first without
cutting anyone off:

    allow post-quantum beside the old choice  ->  update the clients that lag  ->  close the old choice
    issuer and clients can handle ML-DSA      ->  replace the certificate

Every step names the steps it has to wait for. A step is as urgent as the most
urgent finding that waits for it. Steps of the same wave can run in parallel.
"""
from dataclasses import dataclass, field

from .identity import group_identity, group_name

HYBRID = group_identity("X25519MLKEM768")
KINDS = ("learn", "align", "allow", "client", "issuer", "close", "certificate", "code")
CODE_NOTES = {
    "signature": "First make sure everyone who checks these signatures accepts the new ones too",
    "key-exchange": "Keep the old choice beside it until the other side supports the new one",
}


@dataclass
class Step:
    key: str
    kind: str
    action: str
    where: list = field(default_factory=list)
    services: list = field(default_factory=list)
    needs: list = field(default_factory=list)       # keys of steps that have to be finished first
    closes: list = field(default_factory=list)      # keys of backlog items and contradictions
    note: str = ""
    setting: dict | None = None                     # allow only: the exact group list to write, and where
    tier: int = 3
    wave: int = 0
    unlocks: int = 0                                # how many steps wait for this one


def _short(identity):
    return identity.name.removesuffix(" key-exchange")


def _allow(address, deciding, accepted, standard, contradictions):
    """Offer post-quantum first and keep everything that works today."""
    configured = [g.identity for g in deciding.groups or []] if deciding else []
    current = configured or list(dict.fromkeys(f.identity for f in accepted if f.symbol.startswith("TLSv1.3")))
    new = [i for i in configured if i in standard or i.post_quantum and not i.pre_standard] or [HYBRID]
    names = [group_name(i) for i in new + [i for i in current if i not in new]]
    wanted, where = _short(new[0]), address
    if deciding is None:
        action = f"Let the application at {address} accept {wanted} as well, and keep what it accepts today"
    elif not configured:
        where = deciding.where
        action = f"Set ssl_ecdh_curve in the server block at {where}: {wanted} first, and keep the groups it accepts today"
    else:
        where = deciding.groups[0].where
        if current[0] == new[0]:
            action = next((c.fix for c in contradictions if c.type in ("blocked-upgrade", "silent-downgrade")), f"Reload the server that uses {where}")
        else:
            action = f"{'Move' if new[0] in current else 'Add'} {wanted} to the front of the list at {where}, and keep the other groups"
    setting = {"where": where, "groups": ":".join(names)} if deciding and all(names) else None
    return Step(f"allow|{address}", "allow", action, [where], note="Needs OpenSSL 3.5 or later on that server", setting=setting)


def _at_endpoint(address, rows, items, contradictions):
    """All steps for one live address. Several sites can share it."""
    steps, routes, results = [], [r for r, _, _ in rows], [x for _, x, _ in rows]
    deciding = next((r.governor or r.server for r in routes if r.server), None)
    services = sorted({r.service or f"(unmatched) {address}" for r in routes})
    accepted = [f for x in results for f in x.accepted]
    outcomes = list({o.client.name: o for x in results for o in x.clients}.values())
    answered = bool(accepted) or any(x.refused for x in results)
    evidence = accepted if answered else list(deciding.groups or []) if deciding else []
    standard = {f.identity for f in accepted if f.identity.post_quantum and not f.identity.pre_standard}
    places = {address} | {g.where for g in (deciding.groups or [] if deciding else [])}
    exchange = [i for i in items if i.service in services and i.queue == "key-exchange" and places & set(i.where)]
    here = [c for c in contradictions if c.endpoint == address]
    keys = lambda *types: [c.key for c in here if c.type in types]

    def step(kind, name, action, **more):
        steps.append(Step(f"{kind}|{name}", kind, action, services=services, **more))
        return steps[-1].key

    learn = align = None
    if not answered:
        learn = step("learn", address, f"Get an answer from {address}. Until then nobody knows what it accepts", where=[address])
    elif not outcomes:
        learn = step("learn", address, f"Find out which clients use {address}, and record one of each kind: python -m cbomviews record NAME",
                     where=[address])
    drift = [c for c in here if c.type == "config-drift"]
    if drift:
        align = step("align", address, drift[0].fix, where=[deciding.where], closes=keys("config-drift"))

    before = [k for k in (align,) if k]
    held_back = any(o.result == "classical" and o.client.offers & standard and not o.client.classical_first for o in outcomes)
    allowed = answered and (not standard or held_back)
    if allowed:
        allow = _allow(address, deciding, accepted, standard, here)
        allow.services, allow.needs, allow.closes = services, list(before), keys("blocked-upgrade", "silent-downgrade")
        allow.tier = min((i.tier for i in exchange), default=3)
        steps.append(allow)
        before = [allow.key]

    connected = [o for o in outcomes if o.result != "refused"]         # a client that is refused has no access to lose
    old = [f for f in evidence if f.identity.quantum_vulnerable]
    tls12 = any(f.symbol.startswith("TLSv1.2") for f in old) if answered else bool(deciding and "TLSv1.2" in deciding.protocols)
    groups = {_short(f.identity) for f in old if not f.symbol.startswith("TLSv1.2")}
    if old or tls12:
        server = next((r.server for r in routes if r.server and "TLSv1.2" in r.server.protocols), None)
        what = [f"remove {', '.join(sorted(groups))} ({deciding.groups[0].where if deciding and deciding.groups else address})"] if groups else []
        what += [f"turn off TLSv1.2 ({server.protocols_at if server else address})"] if tls12 else []
        behind = [o.client for o in connected if not o.client.offers & (standard or {HYBRID})]
        waits = [step("client", f"{c.name}|key-exchange", f"Update {c.name} so that it supports {_short(HYBRID)}") for c in behind]
        action = " and ".join(what)
        step("close", address, f"Once its clients are ready, {action}" if waits or learn else action[0].upper() + action[1:], where=[address], needs=before + ([learn] if learn else []) + waits,
             closes=keys("hidden-fallback", "open-fallback", *([] if allowed else ["silent-downgrade"])) + [i.key for i in exchange],
             note="Clients that are not recorded may still need it" if outcomes else "")

    for route, cert in [(r, c) for r, _, found in rows for c in found if c.key_identity.quantum_vulnerable]:
        services = [route.service or f"(unmatched) {address}"]
        waits = [] if cert.self_signed else [step("issuer", cert.issuer, f"Get {cert.issuer} to issue ML-DSA certificates")]
        waits += [learn] if learn else []
        waits += [step("client", f"{o.client.name}|certificate", f"Update {o.client.name} so that it accepts ML-DSA certificates")
                  for o in connected if not o.client.checks_ml_dsa]
        step("certificate", cert.file, f"Replace the {cert.key_identity.name.removesuffix(' key')} certificate {cert.file} with an ML-DSA one",
             where=[cert.file], needs=waits, note=f"It expires on {cert.not_after:%d %b %Y}, which is a natural moment for the change",
             closes=[i.key for i in items if i.service in services and cert.file in i.where])
    return steps, places


def _in_code(items, contradictions, elsewhere):
    for i in items:
        places = [w for w in i.where if w not in elsewhere]
        if "code" in i.views and places:
            yield Step(f"code|{i.key}", "code", f"Replace {_short(i.identity)} in the code of {i.service}. Use {i.replacement}", places,
                       [i.service], closes=[i.key], note=CODE_NOTES.get(i.queue, "Check whether stored data still needs the old one"))
    for c in contradictions:
        if c.type == "dormant":
            yield Step(f"code|{c.key}", "code", f"{c.service}: {c.summary}. Remove the import", [e.removesuffix(" imports it") for e in c.evidence],
                       [c.service], closes=[c.key])


def migration_steps(seen, items, contradictions):
    """`seen` holds (route, probe result, certificates) for every route of one scan."""
    by_address, steps, elsewhere = {}, {}, set()
    for route, result, certificates in seen:
        by_address.setdefault(route.endpoint, []).append((route, result, certificates))
        elsewhere |= {c.file for c in certificates}
    found = []
    for address, rows in by_address.items():
        new, places = _at_endpoint(address, rows, items, contradictions)
        found += new
        elsewhere |= places
    for s in found + list(_in_code(items, contradictions, elsewhere)):
        if s.key in steps:                                      # one client or issuer can matter to many endpoints
            known = steps[s.key]
            known.services = sorted(set(known.services) | set(s.services))
            known.needs, known.closes = list(dict.fromkeys(known.needs + s.needs)), list(dict.fromkeys(known.closes + s.closes))
        else:
            steps[s.key] = s

    tiers = {i.key: i.tier for i in items}
    for s in steps.values():
        s.tier = min([s.tier] + [tiers[k] for k in s.closes if k in tiers])

    def wave(s):                # there are no circles: a step only waits for kinds that stand earlier in KINDS
        s.wave = s.wave or 1 + max((wave(steps[n]) for n in s.needs), default=0)
        return s.wave
    for s in sorted(steps.values(), key=wave, reverse=True):
        for n in s.needs:
            steps[n].unlocks += 1
            steps[n].tier = min(steps[n].tier, s.tier)
    return sorted(steps.values(), key=lambda s: (s.wave, s.tier, -s.unlocks, KINDS.index(s.kind), s.key))
