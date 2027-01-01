"""TEAM-OWNED CORE: the order in which to change things.

The backlog says what is urgent. This says what can be done first without
cutting anyone off:

    update a library that is too old  ->
    allow post-quantum beside the old choice  ->  update the clients that lag  ->  close the old choice
    issuer and clients can handle ML-DSA      ->  replace the certificate

Every step names the steps it has to wait for. A step is as urgent as the most
urgent finding that waits for it. Steps of the same wave can run in parallel.
"""
from dataclasses import dataclass, field, replace

from .clients import agree
from .identity import group_identity, ssh_identities
from .model import too_old, words_for

HYBRID = group_identity("X25519MLKEM768")
HOST_KEY = "ssh-mldsa44-ed25519"
KINDS = ("learn", "align", "library", "allow", "client", "issuer", "close", "certificate", "code")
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


def _allow(address, deciding, result, outcomes, standard, contradictions):
    """Offer post-quantum first and keep everything that works today."""
    if deciding and deciding.words and deciding.words.setting == "ssl_policy":
        return _allow_by_policy(address, deciding, outcomes, contradictions)
    words, accepted = words_for(deciding, result.protocol), result.accepted
    configured = [g.identity for g in deciding.groups or []] if deciding else []
    current = configured or list(dict.fromkeys(f.identity for f in accepted if not f.symbol.startswith("TLSv1.2")))
    new = [i for i in configured if i in standard or i.post_quantum and not i.pre_standard] or [HYBRID]
    # The file can be stricter than the running server. Then a restart would cut off whoever needs what the file leaves out.
    after = set(new + current)
    stranded = [o for o in outcomes if o.identity and not o.client.offers & after and not o.detail.startswith("TLSv1.2")]
    keep = list(dict.fromkeys(o.identity for o in stranded)) if outcomes else \
        [f.identity for f in accepted if f.identity not in after and not f.symbol.startswith("TLSv1.2")] if configured and not set(current) & {f.identity for f in accepted} else []
    names = [words.call(i) for i in new + [i for i in current if i not in new] + keep]
    if result.protocol == "SSH":                                # several SSH names can mean the same algorithm, so keep them as they are
        first = [words.call(i) for i in new]
        written = deciding.names_in_order if configured else result.lists["kex"]
        names = first + [n for n in written if n not in first] + [words.call(i) for i in keep]
    wanted, where = words.call(new[0]), address
    if deciding is None:
        action = f"Let the application at {address} accept {wanted} as well, and keep what it accepts today"
    elif not configured:
        where = deciding.where
        action = f"Set {words.setting} in {words.block} {where}: {wanted} first, and keep the groups it accepts today"
    else:
        where = deciding.groups[0].where
        if keep:
            who = f", because {', '.join(o.client.name for o in stranded)} would lose access" if stranded else ""
            action = f"Add {', '.join(map(words.call, keep))} to the list at {where}{who}. Then restart the server, so that it follows the list"
        elif current[0] == new[0] and too_old(deciding):
            action = f"Start the server again, so that it follows {where}"
        elif current[0] == new[0]:
            action = next((c.fix for c in contradictions if c.type in ("blocked-upgrade", "silent-downgrade")), f"Reload the server that uses {where}")
        else:
            action = f"{'Move' if new[0] in current else 'Add'} {wanted} to the front of the list at {where}, and keep the other groups"
    setting = {"where": where, "directive": words.setting, "groups": words.separator.join(names)} if deciding and all(names) else None
    return Step(f"allow|{address}", "allow", action, [where], note=f"Needs {words.needs} on that server", setting=setting)


def _allow_by_policy(address, deciding, outcomes, contradictions):
    """An AWS listener takes a named policy. Its group list cannot be written by hand."""
    words, where, new, setting = deciding.words, deciding.protocols_at, deciding.better_policy, None
    offered = {group_identity(g) for g in deciding.better_groups}
    stranded = [o.client.name for o in outcomes if o.identity and not o.client.offers & offered and not o.detail.startswith("TLSv1.2")]
    if new is None:
        action = f"Find out which ssl_policy {where} sets, then change it to a policy with PQ in its name that keeps the groups in use today"
    elif stranded:
        action = f"Choose an ssl_policy at {where} with PQ in its name. The nearest one is {new}, but {', '.join(stranded)} would lose access with it"
    else:
        setting = {"where": where, "directive": words.setting, "groups": new}
        action = f"Change ssl_policy at {where} to {new}, which keeps every TLS version, cipher and group of the old one"
        if new == deciding.policy:
            action = next((c.fix for c in contradictions if c.type == "blocked-upgrade"), f"Apply the file again: {where} already names {new}")
    return Step(f"allow|{address}", "allow", action, [where], note=f"Needs {words.needs} on that server", setting=setting)


def _at_endpoint(address, rows, items, contradictions, copies):
    """All steps for one live address. Several sites can share it."""
    steps, routes, results = [], [r for r, _, _ in rows], [x for _, x, _ in rows]
    deciding = next((r.governor or r.server for r in routes if r.server), None)
    services = sorted({r.service or f"(unmatched) {address}" for r in routes})
    accepted = [f for x in results for f in x.accepted]
    outcomes = list({o.client.name: o for x in results for o in x.clients}.values())
    answered = bool(accepted) or any(x.refused for x in results)
    evidence = accepted if answered else list(deciding.groups or []) if deciding else []
    standard = {f.identity for f in accepted if f.identity.post_quantum and not f.identity.pre_standard}
    strong = {f.identity for f in accepted if f.identity.post_quantum}
    words = words_for(deciding, results[0].protocol)
    places = {address} | {g.where for g in (deciding.groups or [] if deciding else [])}
    exchange = [i for i in items if i.service in services and i.queue == "key-exchange" and places & set(i.where)]
    here = [c for c in contradictions if c.endpoint == address]
    keys = lambda *types: [c.key for c in here if c.type in types]

    def step(kind, name, action, **more):
        steps.append(Step(name if name.startswith("hostkey-") else f"{kind}|{name}", kind, action, services=services, **more))
        return steps[-1].key

    learn = align = None
    if not answered:
        learn = step("learn", address, f"Get an answer from {address}. Until then nobody knows what it accepts", where=[address])
    elif not outcomes:
        learn = step("learn", address, f"Find out which clients use {address}, and record one of each kind: python -m cbomviews record NAME{words.record}",
                     where=[address])
    drift = [c for c in here if c.type == "config-drift"]
    if drift:
        align = step("align", address, drift[0].fix, where=[deciding.where], closes=keys("config-drift"))

    before = [k for k in (align,) if k]
    held_back = any(o.result == "classical" and o.client.offers & standard and not o.client.classical_first for o in outcomes)
    allowed = answered and (not standard or held_back)
    if allowed and (old_library := too_old(deciding)):
        before.append(step("library", f"{old_library.image}|{old_library.label}", old_library.update, where=[old_library.file],
                           note="First, because a server with the old library refuses to start when its list names a post-quantum group"))
    if allowed:
        allow = _allow(address, deciding, results[0], outcomes, standard, here)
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
        if groups and deciding and deciding.policy:
            what = [f"change ssl_policy ({deciding.protocols_at}) to one without {', '.join(sorted(groups))}, once AWS offers one"]
        what += [f"turn off TLSv1.2 ({server.protocols_at if server else address})"] if tls12 else []
        behind = [o.client for o in connected if not o.client.offers & (strong or {HYBRID})]
        waits = [step("client", f"{c.name}|key-exchange", f"Update {c.name} so that it supports {words.call(HYBRID)}") for c in behind]
        action = " and ".join(what)
        step("close", address, f"Once its clients are ready, {action}" if waits or learn else action[0].upper() + action[1:], where=[address], needs=before + ([learn] if learn else []) + waits,
             closes=keys("hidden-fallback", "open-fallback", *([] if allowed else ["silent-downgrade"])) + [i.key for i in exchange],
             note="Clients that are not recorded may still need it" if outcomes else "")

    answer = results[0]
    weak = [n for n in dict.fromkeys(n for names in answer.lists.values() for n in names) if any(i.classically_broken for i in ssh_identities(n))] \
        if answer.protocol == "SSH" else []
    if weak:            # breakable without a quantum computer, so this does not wait for the post-quantum work
        rest = replace(answer, lists={k: [n for n in names if n not in weak] for k, names in answer.lists.items()})
        stuck = [o.client for o in connected if agree(o.client, rest).result == "refused"]
        waits = [step("client", f"{c.name}|weak", f"Update {c.name}, which only works with {', '.join(weak)}") for c in stuck]
        step("close", f"weak|{address}", f"Turn off {', '.join(weak)} at {address}", where=[address], needs=before + waits,
             closes=[i.key for i in items if i.queue == "fix-now" and i.service in services and address in i.where and "code" not in i.views],
             note="Clients that are not recorded may still need it" if outcomes else "Find out first who still uses it")

    def new_certificate(route, name, what, issuer, **more):
        """Everyone who checks a certificate has to accept the new kind before it is replaced."""
        waits = [step("issuer", issuer, f"Get {issuer} to issue ML-DSA certificates")] if issuer else []
        waits += [learn] if learn else []
        waits += [step("client", f"{o.client.name}|certificate", f"Update {o.client.name} so that it accepts ML-DSA certificates")
                  for o in connected if not o.client.checks_ml_dsa]
        step("certificate", name, f"Replace {what} with an ML-DSA one", needs=waits, **more)

    for route, cert in [(r, c) for r, _, found in rows for c in found if c.key_identity.quantum_vulnerable]:
        services = [route.service or f"(unmatched) {address}"]
        new_certificate(route, cert.file, f"the {cert.key_identity.name.removesuffix(' key')} certificate {cert.file}", None if cert.self_signed else cert.issuer,
                        where=list(dict.fromkeys([cert.file] + copies.get(cert.fingerprint, []))),
                        note=f"It expires on {cert.not_after:%d %b %Y}, which is a natural moment for the change",
                        closes=[i.key for i in items if i.service in services and cert.file in i.where])
    for route, found, f in [(r, found, f) for r, _, found in rows for f in (r.server.also if r.server else [])
                            if f.view == "config" and f.identity.function == "key" and f.identity.quantum_vulnerable]:
        services = [route.service or f"(unmatched) {address}"]
        places.add(f.where)
        if f.identity not in {c.key_identity for c in found}:          # otherwise the step for the certificate itself covers it
            new_certificate(route, f.where, f"the {_short(f.identity).removesuffix(' key')} certificate that {f.symbol} asks for", f"the issuer of {f.symbol}",
                            where=[f.where], closes=[i.key for i in items if i.service in services and f.where in i.where])
    keys = {f.identity for x in results for f in x.also if f.identity.function == "signature"}
    weak = {i for i in keys if i.quantum_vulnerable}
    if weak:            # a server can show several host keys, and each client takes one it knows
        services = sorted({r.service or f"(unmatched) {address}" for r in routes})
        named = ", ".join(sorted(i.name.removesuffix(" signature") for i in weak))
        waits = [] if weak != keys else [step("certificate", f"hostkey-add|{address}", f"Add an {HOST_KEY} host key at {address}, and keep the old one",
                                              where=[address], note="Needs OpenSSH 10.6 or later on that server")]
        waits += [learn] if learn else []
        waits += [step("client", f"{o.client.name}|hostkey", f"Update {o.client.name} so that it accepts {HOST_KEY} host keys")
                  for o in connected if not o.client.checks_ml_dsa]
        step("certificate", f"hostkey-close|{address}", f"Remove the old host key ({named}) at {address}", where=[address], needs=waits,
             note="Every client has to learn the new key first",
             closes=[i.key for i in items if i.service in services and i.identity in weak and "code" not in i.views and "certificate" not in i.views])
    return steps, places


def _in_code(items, contradictions, elsewhere, keystores):
    for i in items:
        places = [w for w in i.where if w not in elsewhere]
        stores = [w for w in places if w.partition("#")[0] in keystores]
        code = [w for w in places if w not in stores]
        if stores and not ("code" in i.views and code):
            files = list(dict.fromkeys(w.partition("#")[0] for w in stores))
            one = f"the keystore {files[0]}" if len(files) == 1 else f"{len(files)} keystores"
            if "#" in stores[0]:
                action = f"Replace the {_short(i.identity).removesuffix(' key')} key in {one} of {i.service}. Use {i.replacement}"
                note = "First find out who checks or uses this key, because a keystore does not say"
            else:
                action = f"Convert {one} of {i.service} to PKCS#12 locked with AES-256: keytool -importkeystore"
                note = "Keep the old file until every program reads the new one"
            yield Step(f"code|{i.key}", "code", action, stores, [i.service], closes=[i.key], note=note)
        elif i.views == ["config"] and i.identity.function == "key" and places:
            yield Step(f"code|{i.key}", "code", f"Replace the {_short(i.identity)} that {places[0]} creates. Use {i.replacement}", places, [i.service],
                       closes=[i.key], note="First find out who checks or uses this key, because the file does not say")
        elif "code" in i.views and places:
            yield Step(f"code|{i.key}", "code", f"Replace {_short(i.identity)} in the code of {i.service}. Use {i.replacement}", places,
                       [i.service], closes=[i.key], note=CODE_NOTES.get(i.queue, "Check whether stored data still needs the old one"))
        elif "binary" in i.views and places:
            files = [f"the program {p}" for p in places]
            yield Step(f"code|{i.key}", "code", f"Replace {_short(i.identity)} in {' and '.join(files[:2])}{' and others' * (len(files) > 2)} of {i.service}. Use {i.replacement}",
                       places, [i.service], closes=[i.key], note="We only have the finished program, so ask who builds it for a new version")
    for c in contradictions:
        if c.type == "dormant":
            yield Step(f"code|{c.key}", "code", f"{c.service}: {c.summary}. Remove the import", [e.removesuffix(" imports it") for e in c.evidence],
                       [c.service], closes=[c.key])


def migration_steps(seen, items, contradictions, keystores=frozenset(), copies=None):
    """`seen` holds (route, probe result, certificates) for every route of one scan. `copies` says in which
    files each certificate was found, by fingerprint."""
    by_address, steps, elsewhere, copies = {}, {}, set(), copies or {}
    for route, result, certificates in seen:
        by_address.setdefault(route.endpoint, []).append((route, result, certificates))
        elsewhere |= {f for c in certificates for f in copies.get(c.fingerprint, [c.file])}
    found = []
    for address, rows in by_address.items():
        new, places = _at_endpoint(address, rows, items, contradictions, copies)
        found += new
        elsewhere |= places
    for s in found + list(_in_code(items, contradictions, elsewhere, keystores)):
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
