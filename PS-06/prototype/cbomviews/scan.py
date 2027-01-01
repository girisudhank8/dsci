"""Read the estate file, run every step, and return one plain dictionary."""
import os
import re
import tomllib
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path

from . import clients as recorded
from .binary import read_file
from .certs import Certificate, read_certificate
from .config_infra import read_infrastructure
from .config_nginx import scan_config
from .config_ssh import scan_sshd_config
from .contradictions import dormant, on_route
from .endpoint_ssh import probe as probe_ssh
from .endpoint_tls import NotInLab, check_lab_address, probe
from .image import read_image
from .keystore import NAMES, read_keystore
from .link import Service, link
from .model import Finding
from .rank import CRITICALITY, EXPOSURE, WEIGHTS, Facts, Plan, confidence, rank
from .source import scan_tree
from .steps import migration_steps


class EstateError(Exception):
    """A mistake in estate.toml, explained for the person who wrote it."""


SSH = "ssh://"
PLAN_FIELDS = ("quantum_early", "quantum_late", "critical_infrastructure")


def _number(value):
    return type(value) in (int, float) and value >= 0


def load_estate(path):
    path = Path(path)
    try:
        estate = tomllib.loads(path.read_text(encoding="utf-8"))
    except OSError as error:
        raise EstateError(f"cannot read {path}: {error.strerror}") from None
    except tomllib.TOMLDecodeError as error:
        raise EstateError(f"{path} is not valid TOML: {error}") from None
    for s in estate.get("services", []):
        if "name" not in s:
            raise EstateError("every [[services]] entry needs a name")
        if "source" in s and not (path.parent / s["source"]).is_dir():
            raise EstateError(f"service {s['name']}: source folder {s['source']} does not exist")
        for i in s.get("images", []):
            if not (path.parent / i).is_file():
                raise EstateError(f"service {s['name']}: image {i} does not exist")
        for k in s.get("keystores", []):
            if not (path.parent / k).is_file():
                raise EstateError(f"service {s['name']}: keystore {k} does not exist")
        for p in s.get("programs", []):
            if not (path.parent / p).is_file():
                raise EstateError(f"service {s['name']}: program {p} does not exist")
        for field, allowed in (("criticality", CRITICALITY), ("exposure", EXPOSURE)):
            if s.get(field) is not None and s[field] not in allowed:
                raise EstateError(f"service {s['name']}: {field} must be one of {', '.join(allowed)}")
        for field in ("shelf_life_years", "trust_years"):
            if field in s and not _number(s[field]):
                raise EstateError(f"service {s['name']}: {field} must be a number of years, 0 or more")
    for c in estate.get("clients", []):
        if not (path.parent / c).is_file():
            raise EstateError(f"recorded client {c} does not exist")
        try:
            recorded.load(path.parent / c)
        except ValueError as error:
            raise EstateError(str(error)) from None
    known = {Path(c).stem for c in estate.get("clients", [])}
    for s in estate.get("services", []):
        if set(s.get("clients", [])) - known:
            raise EstateError(f"service {s['name']}: {', '.join(sorted(set(s['clients']) - known))} is not among the recorded clients")
    for c in estate.get("configs", []) + estate.get("ssh_configs", []):
        if not (path.parent / c).is_file():
            raise EstateError(f"configuration file {c} does not exist")
    for i in estate.get("images", []):
        if not (path.parent / i).is_file():
            raise EstateError(f"image {i} does not exist")
    for c in estate.get("infrastructure", []):
        if not (path.parent / c).exists():
            raise EstateError(f"infrastructure file or folder {c} does not exist")
    for name, address in estate.get("addresses", {}).items():
        if not re.fullmatch(r"\S+:\d+", str(address)):
            raise EstateError(f"[addresses] {name}: write the value as address:port")
    for e in estate.get("endpoints", []):
        host, _, port = e.removeprefix(SSH).rpartition(":")
        if not port.isdigit():
            raise EstateError(f"endpoint {e}: write it as address:port, or as ssh://address:port for an SSH server")
        try:
            check_lab_address(host, estate.get("lab", {}).get("allow", []))
        except ValueError as error:
            raise EstateError(f"endpoint {error}") from None
    unknown = set(estate.get("weights", {})) - set(WEIGHTS)
    if unknown:
        raise EstateError(f"unknown weight: {', '.join(sorted(unknown))}")
    for name, weight in estate.get("weights", {}).items():
        if not _number(weight):
            raise EstateError(f"[weights] {name} must be a number that is 0 or more")
    plan = estate.get("plan", {})
    for name, value in plan.items():
        if name not in PLAN_FIELDS:
            raise EstateError(f"[plan] {name} is not known; use {', '.join(PLAN_FIELDS)}")
        if name.startswith("quantum") and not _number(value):
            raise EstateError(f"[plan] {name} must be a year such as 2035")
    if plan.get("quantum_early", Plan.quantum_early) > plan.get("quantum_late", Plan.quantum_late):
        raise EstateError("[plan] quantum_early must not be after quantum_late")
    for where, table in [("[plan]", plan)] + [(f"service {s['name']}:", s) for s in estate.get("services", [])]:
        if type(table.get("critical_infrastructure", False)) is not bool:
            raise EstateError(f"{where} critical_infrastructure must be true or false")
    return estate


def run_scan(path):
    estate, root = load_estate(path), Path(path).parent
    gaps, code, services, facts, info, stores, programs, libraries = [], {}, [], {}, {}, [], [], []
    for s in estate.get("services", []):
        name, listens, compiled = s["name"], [], {}
        if "source" in s:
            source = scan_tree(root / s["source"], root)
            code[name], listens = source.findings, [(p, f"port in {s['source']}, line {n}") for p, n in source.listens]
            gaps += source.gaps
            compiled = {p.file: p for p in source.programs}
            named_by_code = {}
            for library, file, line in source.libraries:
                named_by_code.setdefault(library, {"service": name, "name": library, "file": file, "line": line})
            libraries += named_by_code.values()
        for p in s.get("programs", []):
            if program := read_file(root / p, p):
                compiled = {p: program} | compiled
            else:
                gaps.append(f"service {name}: {p} is not a compiled program that we can read")
        programs += [(name, p) for p in compiled.values()]
        gaps += [g for p in compiled.values() for g in p.gaps]
        variable = s.get("keystore_password_env", "")
        if variable and variable not in os.environ:
            gaps.append(f"service {name}: the environment variable {variable} with the keystore password is not set")
        named = [root / k for k in s.get("keystores", [])]
        inside = [p for p in sorted((root / s["source"]).rglob("*")) if p.suffix.lower() in NAMES and p.is_file()] if "source" in s else []
        for file in dict.fromkeys(named + inside):
            store = read_keystore(file, file.relative_to(root).as_posix(), os.environ.get(variable))
            stores.append((name, store))
            gaps += store.gaps
        if "port" in s:
            listens = [(s["port"], "the owner's entry in estate.toml")]
        services.append(Service(name, listens, s.get("host")))
        facts[name] = Facts(s.get("shelf_life_years"), s.get("trust_years"), s.get("criticality"), s.get("exposure"))
        info[name] = s

    servers = []
    for c, read in [(c, scan_config) for c in estate.get("configs", [])] + [(c, scan_sshd_config) for c in estate.get("ssh_configs", [])]:
        file = root / c
        config = read(file.read_text(encoding="utf-8", errors="replace"), c, file.parent)
        for block in config.servers:
            block.folder = file.parent
        servers += config.servers
        gaps += config.gaps
    addresses, images = dict(estate.get("addresses", {})), []
    owners = {i: None for i in estate.get("images", [])} | {i: s["name"] for s in estate.get("services", []) for i in s.get("images", [])}
    with ThreadPoolExecutor(4) as pool:
        images += pool.map(lambda i: read_image(root / i, i, addresses), owners)
    for image in images:
        servers += image.servers
        gaps += image.gaps
        stores += [(owners[image.file] or f"(unmatched) {image.file}", k) for k in image.keystores]
        addresses = {n: a for n, a in addresses.items() if n not in image.used}
    infrastructure = read_infrastructure([root / c for c in estate.get("infrastructure", [])], root, addresses)
    servers += infrastructure.servers
    gaps += infrastructure.gaps

    endpoints = estate.get("endpoints", [])
    links = link(services, servers, [e.removeprefix(SSH) for e in endpoints], {e.removeprefix(SSH) for e in endpoints if e.startswith(SSH)})
    gaps += links.gaps
    evidence = {n: list(code.get(n, [])) for n in facts if n in code}
    for name, store in stores:
        evidence.setdefault(name, []).extend(Finding("keystore", "present", i, store.file) for i in store.protection)
    for name, program in programs:
        evidence.setdefault(name, []).extend(program.findings)
    places = {}                                     # fingerprint -> every file that holds this certificate
    contradictions, certificates, cert_days, answers = [], {}, {}, {}
    served, seen = [], []                           # per route: certificate fingerprints; the route and its answer
    clients, allow = [recorded.load(root / c) for c in estate.get("clients", [])], estate.get("lab", {}).get("allow", [])
    now = datetime.now(timezone.utc)
    probed = {}
    for route in links.routes:
        if (route.endpoint, route.sni) not in probed:
            host, _, port = route.endpoint.rpartition(":")
            result = probe_ssh(host, int(port), allow) if route.protocol == "SSH" else probe(host, int(port), route.sni, allow)
            probed[route.endpoint, route.sni] = result
            gaps += result.inconclusive
        result = _with_clients(probed[route.endpoint, route.sni], route, clients, info.get(route.service, {}).get("clients"), allow, gaps)
        seen.append((route, result))
        if answers.get(route.endpoint, "answered") == "answered":       # one weak answer spoils the endpoint
            answers[route.endpoint] = status(result)
        owner = route.service or f"(unmatched) {route.endpoint}"
        facts.setdefault(owner, Facts())
        found = list(_in_effect(route) or [])
        found += result.accepted + result.also + (route.server.also if route.server else [])
        prints, more = _server_certificates(route.server, certificates, places, gaps) if route.server else ([], [])
        served.append(prints)
        for fingerprint, finding in zip(prints, more):
            cert_days.setdefault(owner, {}).setdefault(finding.identity, []).append((certificates[fingerprint].not_after - now).days)
        found += more
        evidence[owner] = evidence.get(owner, []) + [f for f in found if f not in evidence.get(owner, [])]
        for c in on_route(route, code.get(route.service, []), result):
            if c.key not in {x.key for x in contradictions}:
                contradictions.append(c)
    used = {id(x) for r in links.routes for x in (r.server, r.governor)}
    for server in (x for x in servers if id(x) not in used):        # a gap says that no endpoint uses it, but it is still in the files
        owner = f"(unmatched) {server.where}"
        prints, more = _server_certificates(server, certificates, places, gaps)
        if found := list(dict.fromkeys((server.groups or []) + server.also + more)):
            facts.setdefault(owner, Facts())
            evidence.setdefault(owner, []).extend(found)
        for fingerprint, finding in zip(prints, more):
            cert_days.setdefault(owner, {}).setdefault(finding.identity, []).append((certificates[fingerprint].not_after - now).days)
    for f in infrastructure.findings:               # a key that no endpoint uses still has to be replaced
        if not any(f in x.also for x in servers):
            owner = f"(unmatched) {f.file}"
            facts.setdefault(owner, Facts())
            evidence.setdefault(owner, []).append(f)
    for name, e in ((n, e) for n, s in stores for e in s.entries if e.certificate and e.kind == "private key"):
        live = any(r.service == name and e.certificate.fingerprint in c for (r, _), c in zip(seen, served))     # then its use is known: TLS
        evidence[name].append(Finding("certificate" if live else "keystore", "present", e.certificate.key_identity, e.certificate.file))
    for cert in (e.certificate for _, s in stores for e in s.entries if e.certificate):
        certificates.setdefault(cert.fingerprint, cert)
        places.setdefault(cert.fingerprint, []).append(cert.file)
    for cert in (c for i in images for c in i.certificates):
        certificates.setdefault(cert.fingerprint, cert)
        places.setdefault(cert.fingerprint, []).append(cert.file)
    for name, found in code.items():
        contradictions += dormant(name, found)

    weights = {**WEIGHTS, **estate.get("weights", {})}
    plan = Plan(now.year + (now.timetuple().tm_yday - 1) / 365, **estate.get("plan", {}))
    plans = {n: replace(plan, critical_infrastructure=s.get("critical_infrastructure", plan.critical_infrastructure))
             for n, s in info.items()}
    items = [i for name, found in evidence.items()
             for i in rank(name, facts[name], found, weights, cert_days.get(name), plans.get(name, plan))]
    steps = migration_steps([(r, x, [certificates[f] for f in c]) for (r, x), c in zip(seen, served)], items, contradictions,
                            {s.file for _, s in stores}, places)
    order = {"fix-now": 0, "key-exchange": 1, "signature": 2}
    items.sort(key=lambda i: (order[i.queue], i.tier, -i.score, i.key))
    return {
        "format": 1, "scanned_at": now.isoformat(timespec="seconds"), "weights": weights,
        "plan": {name: getattr(plan, name) for name in PLAN_FIELDS},
        "services": [{"name": n, "data_class": info.get(n, {}).get("data_class"),
                      "critical_infrastructure": plans.get(n, plan).critical_infrastructure,
                      "endpoints": sorted({r.endpoint for r in links.routes if r.service == n}),
                      "assets": sorted({f.identity.name for f in evidence.get(n, [])})} for n in facts],
        "routes": [{"endpoint": r.endpoint, "protocol": r.protocol, "sni": r.sni, "service": r.service,
                    "config": r.server.where if r.server else None,
                    "library": (r.governor or r.server).library.label if r.server and (r.governor or r.server).library else None, "basis": list(r.basis),
                    "governed_by": r.governor.where if r.governor else None, "certificates": c,
                    "code_asks": _names(f for f in code.get(r.service, []) if f.role == "server"),
                    "config_allows": _names(_in_effect(r)) if _in_effect(r) is not None else None,
                    "config_ignored": _names(_ignored(r)), "accepts": _names(x.accepted),
                    "clients": [{"client": o.client.name, "result": o.result, "group": o.identity.name if o.identity else None,
                                 "detail": o.detail} for o in x.clients]} for (r, x), c in zip(seen, served)],
        "clients": [{"name": c.name, "protocol": c.protocol, "offers": sorted(i.name for i in c.offers), "checks_ml_dsa": c.checks_ml_dsa,
                     "post_quantum": any(i.post_quantum for i in c.offers)} for c in clients],
        "endpoints": answers,
        "items": [{"key": i.key, "service": i.service, "name": i.identity.name, "queue": i.queue, "tier": i.tier,
                   "best_tier": i.best_tier, "missing": i.missing, "timing": i.timing, "finish_by": i.finish_by,
                   "score": i.score, "confidence": i.confidence, "reasons": i.reasons, "factors": i.factors,
                   "replacement": i.replacement, "views": i.views, "where": i.where} for i in items],
        "contradictions": [{"key": c.key, "type": c.type, "service": c.service, "endpoint": c.endpoint,
                            "summary": c.summary, "declared": c.declared, "evidence": c.evidence, "fix": c.fix}
                           for c in contradictions],
        "steps": [vars(s) for s in steps],
        "assets": _assets(evidence),
        "certificates": [{"file": c.file, "files": list(dict.fromkeys(places[c.fingerprint])), "subject": c.subject, "issuer": c.issuer, "serial": c.serial,
                          "not_before": c.not_before.isoformat(), "not_after": c.not_after.isoformat(),
                          "key": c.key_identity.name, "signature": c.signature_identity.name,
                          "signature_hash": c.signature_hash, "fingerprint": c.fingerprint} for c in certificates.values()],
        "keystores": [{"file": s.file, "format": s.format, "service": name, "protection": [i.name for i in s.protection],
                       "entries": [{"alias": e.alias, "kind": e.kind, "key": e.certificate.key_identity.name if e.certificate else None,
                                    "fingerprint": e.certificate.fingerprint if e.certificate else None,
                                    "not_after": e.certificate.not_after.isoformat() if e.certificate else None} for e in s.entries]}
                      for name, s in stores],
        "source_libraries": libraries,
        "programs": [{"file": p.file, "format": p.format, "service": name, "functions": [f.symbol for f in p.findings],
                      "assets": sorted({f.identity.name for f in p.findings}), "hints": p.hints,
                      "libraries": [{"name": x.name, "version": x.version, "post_quantum": x.post_quantum} for x in p.libraries]} for name, p in programs],
        "images": [{"file": i.file, "service": owners[i.file], "tags": i.tags, "layers": i.layers, "trusted_roots": i.trusted,
                    "libraries": [{"name": x.name, "version": x.version, "file": x.file, "layer": x.layer, "post_quantum": x.post_quantum} for x in i.libraries],
                    "certificates": [{"file": c.file, "layer": i.layer_of(c.file), "fingerprint": c.fingerprint} for c in i.certificates]} for i in images],
        "gaps": list(dict.fromkeys(gaps)),
    }


def _server_certificates(server, certificates, places, gaps):
    """(fingerprints, findings) of the certificates this server block names. Adds them to the two tables."""
    prints, found = [], []
    for shown in server.certificates:
        if isinstance(shown, Certificate):
            cert, shown = shown, shown.file
        else:
            cert = read_certificate(server.folder / shown, shown) if server.folder else None
        if cert is None:
            gaps.append(f"{server.where}: certificate {shown} could not be read")
            continue
        certificates[cert.fingerprint] = cert
        places.setdefault(cert.fingerprint, []).append(shown)
        if cert.holds_private_key:
            note = f"{shown}: a private key is stored in the same file (not read)"
            gaps += [note] if note not in gaps else []
        prints.append(cert.fingerprint)
        found.append(Finding("certificate", "present", cert.key_identity, shown))
    return prints, found


def _names(findings):
    return sorted({f.identity.name for f in findings})


def _in_effect(route):
    """The group list that decides, or None if the configuration does not set one."""
    return (route.governor or route.server).groups if route.server else None


def _ignored(route):
    """Groups this site's own block names in a place where they do nothing."""
    if route.server is None:
        return []
    active = {f.identity for f in _in_effect(route) or []}
    return [f for f in route.server.misplaced + ((route.server.groups or []) if route.governor else []) if f.identity not in active]


def _with_clients(result, route, clients, used, allow, gaps):
    """Add what each recorded client gets. `used` limits it to the clients this service really has."""
    asked = [c for c in clients if c.protocol == route.protocol and (used is None or c.name in used)] if result.accepted else []
    if route.protocol == "SSH":
        return replace(result, clients=[recorded.agree(c, result) for c in asked])
    host, _, port = route.endpoint.rpartition(":")
    with ThreadPoolExecutor(4) as pool:
        got = list(pool.map(lambda c: recorded.replay(c, host, int(port), route.sni, allow), asked))
    unclear = [f"{route.endpoint}: cannot tell what {o.client.name} gets ({o.detail})" for o in got if o.result == "unclear"]
    gaps += unclear
    return replace(result, clients=got, inconclusive=result.inconclusive + unclear)


def status(result):
    """Only a full answer can later prove that a contradiction is gone."""
    if not (result.accepted or result.refused):
        return "no answer"
    return "partly answered" if result.inconclusive else "answered"


def _assets(evidence):
    """One entry per algorithm identity, with every place it was seen."""
    merged = {}
    for service, found in evidence.items():
        for f in found:
            merged.setdefault(f.identity, []).append((service, f))
    return [{"name": i.name, "family": i.family, "params": i.params, "scheme": i.scheme, "function": i.function,
             "resolved": i.resolved, "broken": i.classically_broken, "quantum_vulnerable": i.quantum_vulnerable, "post_quantum": i.post_quantum,
             "confidence": confidence([f for _, f in seen]),
             "occurrences": [{"service": s, "view": f.view, "evidence": f.evidence, "file": f.file, "line": f.line,
                              "symbol": f.symbol} for s, f in seen]}
            for i, seen in sorted(merged.items(), key=lambda x: x[0].name)]
