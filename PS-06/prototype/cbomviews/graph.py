"""What depends on what: data, services, programs, images, settings, libraries, endpoints, certificates, algorithms.

Every edge points from the thing that depends to the thing it needs. So everything behind a library, a
certificate or an algorithm is what has to be checked when it changes.
"""
from .identity import protects

KINDS = {"data": "Data", "service": "Service", "program": "Program", "image": "Container image", "keystore": "Keystore", "config": "Configuration",
         "library": "Library", "endpoint": "Endpoint", "certificate": "Certificate", "algorithm": "Algorithm"}


class _Graph:
    def __init__(self):
        self.nodes, self.edges = {}, {}

    def node(self, kind, key, name=None, detail="", state=""):
        """Returns the id. The first description of a node stays."""
        self.nodes.setdefault(f"{kind}:{key}", {"id": f"{kind}:{key}", "kind": kind, "name": name or key, "detail": detail, "state": state})
        return f"{kind}:{key}"

    def edge(self, start, end, why):
        self.edges.setdefault((start, end), {"from": start, "to": end, "why": why})

    def library(self, x):
        known = x.get("post_quantum")
        name = f"{x['name']} {x.get('version', '')}".strip()
        return self.node("library", name, detail={True: "can do ML-KEM", False: "no ML-KEM"}.get(known, ""), state={True: "pq", False: "old"}.get(known, ""))


def build(scan):
    g, looks = _Graph(), {}
    for a in scan["assets"]:
        looks[a["name"]] = "broken" if a.get("broken") else "pq" if a["post_quantum"] else "old" if a["quantum_vulnerable"] else ""
    algorithm = lambda name: g.node("algorithm", name, state=looks.get(name, "pq" if protects(name) else ""))
    service = lambda name: g.node("service", name) if name and not name.startswith("(unmatched)") else None

    certificates = {}
    for c in scan["certificates"]:
        certificates[c["fingerprint"]] = g.node("certificate", c["fingerprint"][:16], c["subject"], f"until {c['not_after'][:10]}")
        g.edge(certificates[c["fingerprint"]], algorithm(c["key"]), "has the key type")
    for s in scan["services"]:
        if service(s["name"]) and s.get("data_class"):
            g.edge(g.node("data", s["data_class"]), service(s["name"]), "is handled by")
    for a in scan["assets"]:
        for o in a["occurrences"]:
            if o["view"] == "code" and service(o["service"]):
                g.edge(service(o["service"]), algorithm(a["name"]), "uses in its code")
    for x in scan.get("source_libraries", []):
        if service(x["service"]):
            g.edge(service(x["service"]), g.library(x), "imports")
    for p in scan.get("programs", []):
        program = g.node("program", p["file"])
        if service(p["service"]):
            g.edge(service(p["service"]), program, "contains")
        for x in p["libraries"]:
            g.edge(program, g.library(x), "loads")
        for name in p["assets"]:
            g.edge(program, algorithm(name), "takes from a library")
    for k in scan.get("keystores", []):
        store = g.node("keystore", k["file"])
        if service(k["service"]):
            g.edge(service(k["service"]), store, "reads")
        for name in k["protection"]:
            g.edge(store, algorithm(name), "is locked with")
        for fingerprint in {e["fingerprint"] for e in k["entries"]} & certificates.keys():
            g.edge(store, certificates[fingerprint], "holds")
    images = {}
    for i in scan.get("images", []):
        images[i["file"]] = g.node("image", i["file"], i["tags"][0] if i["tags"] else i["file"])
        if service(i["service"]):
            g.edge(service(i["service"]), images[i["file"]], "runs in")
        for x in i["libraries"]:
            g.edge(images[i["file"]], g.library(x), "contains")
        for c in i["certificates"]:
            if c["fingerprint"] in certificates:
                g.edge(images[i["file"]], certificates[c["fingerprint"]], "contains")
    for r in scan["routes"]:
        endpoint, owner = g.node("endpoint", r["endpoint"]), service(r["service"])
        for where, why in ((r["config"], "sets up"), (r["governed_by"], "decides the group list for")):
            if where:
                config = g.node("config", where)
                g.edge(config, endpoint, why)
                image = images.get(where.partition("!/")[0])
                if image:
                    g.edge(image, config, "contains")
                if owner:
                    g.edge(owner, config, "is served through")
                    if image:
                        g.edge(owner, image, "is served by")
        if not r["config"] and owner:
            g.edge(owner, endpoint, "listens on")
        for name in r["accepts"]:
            g.edge(endpoint, algorithm(name), "accepts")
        for fingerprint in r["certificates"]:
            if fingerprint in certificates:
                g.edge(endpoint, certificates[fingerprint], "shows")
    return {"nodes": list(g.nodes.values()), "edges": list(g.edges.values())}


def reach(graph, start):
    """Everything that `start` needs and everything that needs it, but not what only shares something with it."""
    found = {start}
    for a, b in (("from", "to"), ("to", "from")):
        seen, todo = {start}, [start]
        while todo:
            at = todo.pop()
            for e in graph["edges"]:
                if e[a] == at and e[b] not in seen:
                    seen.add(e[b])
                    todo.append(e[b])
        found |= seen
    return found
