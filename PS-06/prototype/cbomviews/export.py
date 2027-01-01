"""Turn a scan into a CycloneDX 1.7 CBOM."""
import re
import uuid

from .identity import protects

PRIMITIVE = {"signature": "signature", "encryption": "pke", "hash": "hash", "mac": "mac", "key": "unknown",
             "key-derivation": "kdf"}
FUNCTIONS = {"signature": ["sign", "verify"], "encryption": ["encrypt", "decrypt"], "hash": ["digest"], "mac": ["tag"],
             "cipher": ["encrypt", "decrypt"], "key-exchange": ["keyderive"], "key": ["unknown"], "key-derivation": ["keyderive"]}
TECHNIQUE = {"code": "source-code-analysis", "endpoint": "dynamic-analysis", "binary": "binary-analysis"}
MODES = {"cbc", "ecb", "ccm", "gcm", "cfb", "ofb", "ctr"}
PADDING = {"PKCS1v15": "pkcs1v15", "OAEP": "oaep"}
OID = {"RSA-2048 key": "1.2.840.113549.1.1.1", "SHA-256 hash": "2.16.840.1.101.3.4.2.1", "MD5 hash": "1.2.840.113549.2.5",
       "SHA-1 hash": "1.3.14.3.2.26"}


def _ref(kind, name):
    return f"{kind}:" + re.sub(r"[^a-z0-9.]+", "-", name.lower()).strip("-")


def _algorithm(a):
    function, family = a["function"], a["family"]
    if function == "key-exchange":
        primitive = "combiner" if protects(family) and not family.startswith("MLKEM") else "kem" if "MLKEM" in family else "key-agree"
        primitive = "pke" if a["scheme"] == "key-transport" else primitive
    elif function == "cipher":
        primitive = "ae" if a["scheme"] == "GCM" or "Poly1305" in family else "stream-cipher" if family == "RC4" else "block-cipher"
    else:
        primitive = PRIMITIVE.get(function, "unknown")
    out = {"primitive": primitive if a["resolved"] else "unknown", "cryptoFunctions": FUNCTIONS[function]}
    if a["params"]:
        out["parameterSetIdentifier"] = a["params"]
    if (a["scheme"] or "").lower() in MODES:
        out["mode"] = a["scheme"].lower()
    if a["scheme"] in PADDING:
        out["padding"] = PADDING[a["scheme"]]
    if a["quantum_vulnerable"]:
        out["nistQuantumSecurityLevel"] = 0
    return {"assetType": "algorithm", "algorithmProperties": out, **({"oid": OID[a["name"]]} if a["name"] in OID else {})}


def _evidence(name, confidence, occurrences):
    views = list(dict.fromkeys(o["view"] for o in occurrences))
    return {
        "identity": [{"field": "name", "confidence": confidence, "concludedValue": name,
                      "methods": [{"technique": TECHNIQUE.get(v, "other"), "confidence": .5, "value": v} for v in views]}],
        "occurrences": [{"location": o["file"], **({"line": o["line"]} if o["line"] else {}),
                         **({"symbol": o["symbol"]} if o["symbol"] else {}),
                         "additionalContext": f"{o['evidence']}; service {o['service']}"} for o in occurrences]}


def to_cyclonedx(scan):
    components, dependencies = [], []
    for a in scan["assets"]:
        components.append({"type": "cryptographic-asset", "bom-ref": _ref("crypto", a["name"]), "name": a["name"],
                           "cryptoProperties": _algorithm(a),
                           "evidence": _evidence(a["name"], a["confidence"], a["occurrences"])})
    known = {c["bom-ref"] for c in components}
    for c in scan["certificates"]:
        ref = f"cert:{c['fingerprint'][:16]}"
        key = _ref("crypto", c["key"])
        components.append({
            "type": "cryptographic-asset", "bom-ref": ref, "name": c["subject"],
            "hashes": [{"alg": "SHA-256", "content": c["fingerprint"]}],
            "cryptoProperties": {"assetType": "certificate", "certificateProperties": {
                "subjectName": c["subject"], "issuerName": c["issuer"], "notValidBefore": c["not_before"],
                "notValidAfter": c["not_after"], "certificateFormat": "X.509"}},
            "evidence": _evidence(c["subject"], .5, [{"view": "certificate", "evidence": "present", "file": f, "line": None,
                                                      "symbol": "", "service": "see dependencies"} for f in c.get("files", [c["file"]])]),
            "properties": [{"name": "cbomviews:signature", "value": c["signature"]}]})
        dependencies.append({"ref": ref, "dependsOn": [key] if key in known else []})
    for k in scan.get("keystores", []):
        ref = _ref("keystore", k["file"])
        components.append({"type": "file", "bom-ref": ref, "name": k["file"], "properties": [
            {"name": "cbomviews:keystore-format", "value": k["format"]},
            *({"name": "cbomviews:keystore-entry", "value": f"{e['alias']}: {e['kind']}, {e['key'] or 'type not known'}"} for e in k["entries"])]})
        uses = {_ref("crypto", n) for n in k["protection"]} & known | {f"cert:{e['fingerprint'][:16]}" for e in k["entries"] if e["fingerprint"]}
        dependencies.append({"ref": ref, "dependsOn": sorted(uses)})
    libraries = {}
    for i in scan.get("images", []):
        for x in i["libraries"]:
            libraries.setdefault((x["name"], x["version"]), []).append(x)
        components.append({"type": "container", "bom-ref": _ref("image", i["file"]), "name": i["tags"][0] if i["tags"] else i["file"],
                           "properties": [{"name": "cbomviews:image-file", "value": i["file"]}]})
        dependencies.append({"ref": _ref("image", i["file"]), "dependsOn": sorted(
            {_ref("library", f"{x['name']}@{x['version']}") for x in i["libraries"]} | {f"cert:{c['fingerprint'][:16]}" for c in i["certificates"]})})
    for p in scan.get("programs", []):
        for x in p["libraries"]:
            libraries.setdefault((x["name"], x["version"]), []).append({**x, "file": p["file"], "layer": None})
        components.append({"type": "application", "bom-ref": _ref("program", p["file"]), "name": p["file"], "properties": [
            {"name": "cbomviews:program-format", "value": p["format"]},
            *({"name": "cbomviews:hint", "value": f"{h['name']}: {h['why']}"} for h in p["hints"])]})
        dependencies.append({"ref": _ref("program", p["file"]), "dependsOn": sorted(
            {_ref("library", f"{x['name']}@{x['version']}") for x in p["libraries"]} | {_ref("crypto", n) for n in p["assets"]} & known)})
    used = {}
    for x in scan.get("source_libraries", []):
        libraries.setdefault((x["name"], ""), []).append({**x, "post_quantum": None})
        used.setdefault(x["service"], set()).add(_ref("library", f"{x['name']}@"))
    for (name, version), seen in libraries.items():
        components.append({
            "type": "library", "bom-ref": _ref("library", f"{name}@{version}"), "name": name, **({"version": version} if version else {}),
            "properties": [{"name": "cbomviews:ml-kem", "value": {True: "yes", False: "no", None: "not known"}[seen[0]["post_quantum"]]}],
            "evidence": {"occurrences": [{"location": x["file"], **({"line": x["line"]} if "line" in x else {}), "additionalContext":
                                          "imported by this source file" if "line" in x else f"image layer {x['layer']}" if x["layer"] else "linked by this program"} for x in seen]}})
    services, protocols = [], {r["endpoint"]: r.get("protocol") for r in scan["routes"]}
    images = {(r["service"], i["file"]) for r in scan["routes"] for i in scan.get("images", []) if (r["config"] or "").startswith(i["file"] + "!/")}
    for s in scan["services"]:
        ref = _ref("service", s["name"])
        notes = [{"name": f"cbomviews:contradiction:{c['type']}", "value": f"{c['summary']} [{c['endpoint'] or 'code'}]"}
                 for c in scan["contradictions"] if (c["service"] or f"(unmatched) {c['endpoint']}") == s["name"]]
        notes += [{"name": f"cbomviews:backlog:tier-{i['tier']}", "value": f"{i['name']}: {'; '.join(i['reasons'])}"}
                  for i in scan["items"] if i["service"] == s["name"]]
        services.append({"bom-ref": ref, "name": s["name"],
                         **({"endpoints": [f"{'ssh' if protocols.get(e) == 'SSH' else 'https'}://{e}" for e in s["endpoints"]]} if s["endpoints"] else {}),
                         **({"data": [{"flow": "unknown", "classification": s["data_class"]}]} if s["data_class"] else {}),
                         **({"properties": notes} if notes else {})})
        certs = {f"cert:{f[:16]}" for r in scan["routes"] if (r["service"] or f"(unmatched) {r['endpoint']}") == s["name"]
                 for f in r["certificates"]}
        dependencies.append({"ref": ref, "dependsOn": sorted(
            {_ref("crypto", n) for n in s["assets"]} & known | certs | {_ref("keystore", k["file"]) for k in scan.get("keystores", []) if k["service"] == s["name"]}
            | {_ref("program", p["file"]) for p in scan.get("programs", []) if p["service"] == s["name"]}
            | {_ref("image", i["file"]) for i in scan.get("images", []) if i["service"] == s["name"] or (s["name"], i["file"]) in images}
            | used.get(s["name"], set()))})
    return {"$schema": "http://cyclonedx.org/schema/bom-1.7.schema.json", "bomFormat": "CycloneDX", "specVersion": "1.7",
            "serialNumber": f"urn:uuid:{uuid.uuid4()}", "version": 1,
            "metadata": {"timestamp": scan["scanned_at"],
                         "tools": {"components": [{"type": "application", "name": "cbomviews", "version": "0.1-prototype"}]},
                         "properties": [{"name": "cbomviews:not-covered", "value": g} for g in scan["gaps"]]},
            "components": components, "services": services, "dependencies": dependencies}
