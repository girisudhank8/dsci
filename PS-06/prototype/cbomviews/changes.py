"""TEAM-OWNED CORE (PS-06: "the change tracking").

Compares two scans by stable keys that ignore line numbers. A contradiction is
closed, and a backlog item removed, only if its endpoint answered fully in the
new scan. Otherwise it is unconfirmed: not seeing a problem does not prove it
is gone. For the same reason a client's problem is closed only if that client
was asked again.
"""
from .identity import protects


def _by_client(scan):
    return {(r["endpoint"], r.get("service"), c["client"]): c["result"] for r in scan.get("routes", []) for c in r.get("clients", [])}


def _clients(old, new):
    """Which clients a change cut off, and how many connections are post-quantum, over pairs asked both times."""
    was, now = _by_client(old), _by_client(new)
    both = sorted((k for k in was.keys() & now.keys() if "unclear" not in (was[k], now[k])), key=str)
    lost = [f"{client} can no longer connect to {service or 'an unmatched service'} ({place})" for place, service, client in both
            if was[place, service, client] != "refused" == now[place, service, client]]
    count = lambda gets: sum(gets[k] == "post-quantum" for k in both)
    return lost, {"before": count(was), "after": count(now), "of": len(both)} if both else None


def _added_post_quantum(old, c):
    """The safe route adds post-quantum beside classical first. That shows up as an open fallback, but it is
    better than before if the endpoint is known to have accepted only classical."""
    before = [name for r in old.get("routes", []) if r["endpoint"] == c["endpoint"] for name in r.get("accepts", [])]
    return c.get("type") == "open-fallback" and bool(before) and not any(map(protects, before))


def compare(old, new):
    a, b = ({i["key"]: i for i in s["items"]} for s in (old, new))
    moved = []
    for key in sorted(a.keys() & b.keys()):
        if a[key]["tier"] != b[key]["tier"]:
            before, after = a[key]["factors"], b[key]["factors"]
            moved.append({"key": key, "from": a[key]["tier"], "to": b[key]["tier"],
                          "why": [f"{f} {_show(before.get(f))} -> {_show(after.get(f))}"
                                  for f in sorted(before.keys() | after.keys()) if before.get(f) != after.get(f)]
                                 + [f"timing {x} -> {y}" for x, y in [(a[key].get("timing"), b[key].get("timing"))] if x != y]
                                 + ["the planning years changed"] * (old.get("plan") != new.get("plan"))
                                 or ["the weights changed"]})
    was, now = ({c["key"]: c for c in s["contradictions"]} for s in (old, new))
    answered = lambda places: all(new["endpoints"].get(p) == "answered" for p in places)
    asked = lambda scan, place: {c["client"] for r in scan.get("routes", []) if r["endpoint"] == place for c in r.get("clients", [])}
    same_clients = lambda c: c.get("type") != "silent-downgrade" or asked(old, c["endpoint"]) <= asked(new, c["endpoint"])
    gone = {k: answered([was[k]["endpoint"]] if was[k]["endpoint"] else []) and same_clients(was[k])
            for k in sorted(was.keys() - now.keys())}
    left = {k: answered([p for p in a[k].get("where", []) if p in old["endpoints"]]) for k in sorted(a.keys() - b.keys())}
    opened = sorted(now.keys() - was.keys())
    better = [k for k in opened if _added_post_quantum(old, now[k])]
    locked_out, protected = _clients(old, new)
    return {"added": sorted(b.keys() - a.keys()), "removed": [k for k, sure in left.items() if sure], "moved": moved,
            "opened": [k for k in opened if k not in better], "closed": [k for k, sure in gone.items() if sure],
            "progress": [f"{now[k]['service'] or 'unmatched'} ({now[k]['endpoint']}) was classical only and now accepts post-quantum too; "
                         "the next step is to close classical" for k in better], "locked_out": locked_out, "protected": protected,
            "unconfirmed": [k for k, sure in (gone | left).items() if not sure]}


def _show(value):
    return "n/a" if value is None else f"{value:g}"
