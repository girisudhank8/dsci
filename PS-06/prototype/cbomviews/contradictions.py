"""TEAM-OWNED CORE: the contradiction rules.

Each rule compares two views and cites the evidence on both sides. An
endpoint's silence is never used as evidence: a group counts as refused only
if the server clearly said no.

One result is not a contradiction: an `open-fallback` is a classical option that
the configuration admits. It is unfinished work, and a normal stage of a safe
migration. It becomes a `hidden-fallback` if the configuration does not admit it.
"""
from dataclasses import dataclass, field

from .endpoint_tls import FFDHE, RSA_TRANSPORT
from .model import too_old, words_for


@dataclass
class Contradiction:
    type: str
    service: str | None
    endpoint: str | None
    summary: str
    evidence: list = field(default_factory=list)
    fix: str = ""
    declared: str | None = None     # fallbacks only: does the configuration admit it? yes | no | unknown
    subject: str = ""

    @property
    def key(self):
        """Stable name for tracking. It leaves out line numbers on purpose."""
        return "|".join((self.type, self.service or "-", self.endpoint or "-", self.subject))


def _names(identities):
    return ", ".join(sorted({i.name.removesuffix(" key-exchange") for i in identities}))


def _says(f):
    verb = {"code": "code asks for", "config": "configuration lists", "endpoint": "endpoint accepts"}[f.view]
    how = f" ({f.symbol})" if f.view == "endpoint" else ""
    how = " in ssl_ciphers, where it has no effect" if f.evidence == "misplaced" else how
    return f"{f.where} {verb} {_names([f.identity])}{how}"


def _declared(accepted, server, deciding):
    """Does the configuration admit this classical option?"""
    if server is None:
        return "unknown"
    old = accepted.symbol.startswith("TLSv1.2")
    if old and "TLSv1.2" not in server.protocols:
        return "no"
    if old and accepted.identity in (RSA_TRANSPORT, FFDHE):     # set by the protocol version, not by the group list
        return "yes"
    if deciding.groups is None:
        return "unknown"
    return "yes" if accepted.identity in {g.identity for g in deciding.groups} else "no"


def _downgraded(base, standard, groups, outcomes, protocol):
    """Both sides support post-quantum, and the server still picks classical. Listing the accepted groups cannot show this."""
    shared = {f.identity for f in standard}
    outcomes = [o for o in outcomes if o.result != "unclear"]
    hit = [o for o in outcomes if o.result == "classical" and o.client.offers & shared]
    if not hit:
        return []
    hesitant = [o.client.name for o in hit if o.client.classical_first]
    wanted, got = _names(set().union(*(o.client.offers & shared for o in hit))), _names({o.identity for o in hit})
    one = len(hit) == 1
    if protocol == "SSH":
        fix = f"{', '.join(hesitant)} asks for classical first, and in SSH the client's order decides. Change KexAlgorithms on that client"
    elif len(hesitant) == len(hit):
        fix = (f"{', '.join(hesitant)} asks for classical first. Change that client, or let the server insist: write "
               "post-quantum/classical with '/' between them, let the server's order win, and use OpenSSL 3.5 or later")
    elif groups and groups[0].identity.post_quantum:
        fix = f"{groups[0].where} already lists post-quantum first, so reload the server and check for another TLS terminator in front"
    else:
        fix = "The server prefers classical. List the post-quantum group first" + (f" at {groups[0].where}" if groups else "")
    return [Contradiction(
        "silent-downgrade", *base,
        f"{len(hit)} of {len(outcomes)} recorded clients support{'s' * one} {wanted} but get{'s' * one} {got}",
        [_says(standard[0])] + [f"{o.client.name} offers {_names(o.client.offers & shared)} and gets {_names([o.identity])}" for o in hit], fix)]


def _add_post_quantum(deciding):
    return f"change ssl_policy to {deciding.better_policy}" if deciding.better_policy else "add a post-quantum group"


def _closing_order(outcomes, strong, steps):
    """How to turn classical off without locking anyone out, as far as the recorded clients tell."""
    steps = ", ".join(steps)
    if not outcomes:
        return f"Once every client supports post-quantum: {steps}"
    shared = {f.identity for f in strong}
    behind = [o.client.name for o in outcomes if o.result != "refused" and not o.client.offers & shared]    # refused: nothing to lose
    if behind:
        return f"First update {', '.join(behind)}, which would lose access. Then {steps}"
    who = "The recorded client does not need it" if len(outcomes) == 1 else f"None of the {len(outcomes)} recorded clients needs it"
    return f"{who}, so {steps}. Clients you have not recorded may still need it"


def on_route(route, code, result):
    """Compare code, configuration and live endpoint for one route.

    nginx picks the groups in the default server, before it knows which site the client wants
    (measured in arXiv 2609.07849 and by lab/real_nginx.py on nginx 1.30; the nginx manual does
    not say so). Protocol versions do follow the site, with OpenSSL 1.1.1 or later."""
    server, found = route.server, []
    deciding = route.governor or server
    words = words_for(deciding, result.protocol)
    base = (route.service, route.endpoint)
    accepted = {f.identity for f in result.accepted}
    pq = [f for f in result.accepted if f.identity.post_quantum]
    standard = [f for f in pq if not f.identity.pre_standard]       # an old draft does not serve today's clients
    classical = [f for f in result.accepted if f.identity.quantum_vulnerable]
    groups, own = ((deciding.groups or []), (server.groups or [])) if server else ([], [])
    overruled = bool(own) and {g.identity for g in own} != {g.identity for g in groups}
    decides = f"{deciding.where} is the default server for {route.endpoint}, so its groups apply to every site there" if overruled else ""
    misplaced = [f for f in server.misplaced if f.identity.post_quantum] if server else []
    wanted = [f for f in code if f.role == "server" and f.identity.post_quantum] + \
             [f for f in own if f.identity.post_quantum] + misplaced
    refused_wanted = [f for f in wanted if f.identity in result.refused]
    undeclared_fallback = False

    if pq and classical:
        answers = [_declared(f, server, deciding) for f in classical]
        declared = next((a for a in ("no", "unknown") if a in answers), "yes")
        undeclared_fallback = declared == "no"
        evidence = [_says(pq[0])] + [_says(f) for f in classical]
        evidence += [_says(g) for g in groups if g.identity in {f.identity for f in classical}]
        steps = []
        if any(f.symbol.startswith("TLSv1.2") for f in classical):
            steps.append("turn off TLSv1.2" + (f" ({server.protocols_at})" if server else ""))
            if server and "TLSv1.2" in server.protocols:
                evidence.append(f"{server.protocols_at} allows TLSv1.2, which has no post-quantum key exchange")
        if any(not f.symbol.startswith("TLSv1.2") for f in classical):
            steps.append(f"change ssl_policy ({deciding.protocols_at}) to one without classical groups, once AWS offers one" if deciding and deciding.policy
                         else "remove the classical groups" + (f" ({groups[0].where})" if groups else ""))
        evidence += [f"{o.client.name} gets {_names([o.identity])}" for o in result.clients if o.result == "classical"]
        found.append(Contradiction(
            "open-fallback" if declared == "yes" else "hidden-fallback", *base, f"accepts post-quantum but also {_names([f.identity for f in classical])}",
            evidence, _closing_order(result.clients, pq, steps), declared))
    if standard:
        found += _downgraded(base, standard, groups, result.clients, result.protocol)

    if refused_wanted and not standard:
        moved = [f for f in refused_wanted if f.evidence == "misplaced"]
        if moved:
            fix = f"Move {_names([f.identity for f in moved])} from ssl_ciphers at {moved[0].where} to ssl_ecdh_curve"
        elif overruled and not any(g.identity.post_quantum for g in groups):
            fix = (f"Change the default server, not this site: {_add_post_quantum(deciding)} at "
                   f"{groups[0].where if groups else deciding.where}. This affects every site on {route.endpoint}")
        elif any(f.view == "config" for f in refused_wanted):
            fix = f"The running server does not follow {groups[0].where}. {words.restart}"
        elif groups:
            fix = f"Fix the proxy, not the application: {_add_post_quantum(deciding)} at {groups[0].where}"
        elif server:
            fix = f"Set {words.setting} in {server.where}. It needs {words.needs}"
        else:
            fix = "The application asks for it but the running process refuses: check its OpenSSL version"
        old = too_old(deciding)
        if old:             # both measured on real servers: an unknown name in the list makes the whole file invalid
            listed = [f for f in groups if f.identity.post_quantum]
            fix = f"{old.update}. " + ("With the old library, " if listed else f"Then: {fix}. Not the other way round, because with the old library ") + (
                "sshd does not start with a list that names it" if result.protocol == "SSH" else
                "nginx rejects a list that names it: a reload changes nothing, and after a stop it does not start again")
        found.append(Contradiction(
            "blocked-upgrade", *base, f"{_names([f.identity for f in refused_wanted])} is requested but refused",
            [_says(f) for f in refused_wanted] + [_says(f) for f in result.accepted] +
            [f"{result.address} refuses {_names([f.identity for f in refused_wanted])}"] +
            ([f"{old.file} has {old.label}, which has no ML-KEM"] if old else []), fix))

    drifted = _drift(server, deciding, result, accepted)
    if drifted and not undeclared_fallback and not (refused_wanted and not standard):
        found.append(Contradiction("config-drift", *base, "; ".join(drifted),
                                   [_says(g) for g in groups] + [_says(f) for f in result.accepted],
                                   f"Find out which is right, then align {deciding.where} and the running server"))
    if overruled and not found:
        found.append(Contradiction("config-drift", *base, f"the group list at {own[0].where} has no effect",
                                   [_says(g) for g in own + groups] + [_says(f) for f in result.accepted],
                                   f"Remove it, or move the wanted groups to {deciding.where}"))
    for c in found:
        c.evidence += [decides] if decides else []
    return found


def _drift(server, deciding, result, accepted):
    if server is None:
        return []
    out = []
    if deciding.groups is not None:
        configured = {g.identity for g in deciding.groups}
        extra = accepted - configured - {RSA_TRANSPORT, FFDHE}
        missing = configured & set(result.refused)
        out += [f"accepts {_names(extra)}, which is not configured"] if extra else []
        out += [f"refuses {_names(missing)}, which is configured"] if missing else []
    if "TLSv1.2" not in server.protocols and any(f.symbol.startswith("TLSv1.2") for f in result.accepted):
        out.append("accepts TLSv1.2, which is not configured")
    return out


def dormant(service, code):
    """Algorithms that are imported but used nowhere in the service."""
    active = {f.identity.family for f in code if not f.unused}
    unused = {}
    for f in code:
        if f.unused and f.identity.family not in active:
            unused.setdefault(f.identity, []).append(f)
    return [Contradiction("dormant", service, None, f"{i.name} is imported but never used",
                          [f"{f.where} imports it" for f in seen], "Remove the import, or lower its priority",
                          subject=i.name) for i, seen in unused.items()]
