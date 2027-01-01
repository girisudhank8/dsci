"""One self-contained HTML page for a scan.

The main picture is one line per service, from code to client, that breaks where
post-quantum gets lost. The inventory below it follows the CBOM page of our
earlier Qubit-Guard tool. Every number is counted from the scan, "unknown" is
never shown as safe, and all text is escaped because it comes from scanned files.
"""
import json
from datetime import datetime
from html import escape

from .identity import protects
from .rank import TIER_MEANING

EXPIRY_DAYS = 90
SHOWN_PLACES = 4
SHOWN_STEPS = 8

STYLE = """
:root{--page:#e9eef1;--card:#fff;--ink:#14232c;--dim:#526470;--line:#cad5db;--pq:#00707c;--old:#b35900;--bad:#b5182a;--good:#00707c;--warn:#8f4a00;
--head:Bahnschrift,"DIN Alternate","Avenir Next",system-ui,sans-serif;--w:186px}
@media(prefers-color-scheme:dark){:root{--page:#0f1a21;--card:#17252e;--ink:#e3ebef;--dim:#a0b2bd;--line:#334652;--pq:#4cc3ce;--old:#f0a04b;--bad:#ff7f86;--good:#4cc3ce;--warn:#f0a04b}}
*{box-sizing:border-box}body{margin:0;background:var(--page);color:var(--ink);font:15px/1.5 "Segoe UI Variable Text","Segoe UI",Seravek,system-ui,sans-serif}
main{max-width:1240px;margin:0 auto;padding:32px 24px 64px}h1,h2,h3,th,.names,.counts b{font-family:var(--head)}
h1{font-size:32px;line-height:1.15;font-weight:600;margin:0;max-width:24em;text-wrap:balance}h2{font-size:21px;font-weight:600;margin:44px 0 4px}h3{font-size:17px;font-weight:600;margin:0}
p{margin:4px 0;max-width:76ch}.dim,th{color:var(--dim)}.lead{font-size:18px;margin:10px 0 0}.top{display:flex;flex-wrap:wrap;justify-content:space-between;gap:8px 24px;margin-bottom:20px}
.wrap{overflow-x:auto;background:var(--card);border:1px solid var(--line);border-radius:6px;margin-top:12px}table{border-collapse:collapse;width:100%}
th,td{text-align:left;vertical-align:top;padding:9px 14px;border-bottom:1px solid var(--line)}th{font-size:14px;font-weight:600}tr:last-child td{border-bottom:0}
code{font:12.5px/1.5 "Cascadia Mono",Consolas,ui-monospace,monospace;overflow-wrap:anywhere}.bad{color:var(--bad)}.warn{color:var(--warn)}.good{color:var(--good)}.bad,.warn,.good{font-weight:600}
.keep{white-space:nowrap}a.open-fallback{text-decoration-color:var(--old)}
a{color:inherit;text-decoration-color:var(--bad);text-decoration-thickness:2px;text-underline-offset:3px}label{color:var(--dim)}
select{font:inherit;color:var(--ink);background:var(--card);border:1px solid var(--line);border-radius:4px;padding:6px 10px;margin-left:6px}
:focus-visible{outline:3px solid var(--pq);outline-offset:2px}[hidden]{display:none!important}
.sr{position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(50%);white-space:nowrap}
.path{table-layout:fixed;width:1190px}.path th{vertical-align:bottom}.path th:nth-child(1){width:150px}.path .at{width:var(--w)}.path .gets{width:256px}
.path td{position:relative;padding-top:14px;padding-bottom:12px;height:78px}.path td:first-child{font-weight:600;overflow-wrap:anywhere}.path small{display:block;font-size:13px;line-height:1.35;color:var(--dim)}
.path b{display:block;font-size:14px;font-weight:600;line-height:1.35;margin-top:6px}
.path :is([data-state=unset],[data-state=unread]) b{font-weight:400;color:var(--dim)}
.mark{display:block;position:relative;z-index:1;width:18px;height:18px;border-radius:50%;background:var(--card)}
[data-state=pq]>.mark{background:var(--pq)}[data-state=both]>.mark{background:linear-gradient(90deg,var(--pq) 50%,var(--old) 50%)}
[data-state=old]>.mark{border:4px solid var(--old)}[data-state=unknown]>.mark{border:2px dashed var(--dim)}
[data-state=ignored]>.mark{border:3px solid var(--pq);background:linear-gradient(135deg,var(--card) 42%,var(--bad) 42%,var(--bad) 58%,var(--card) 58%)}
[data-state=unset]>.mark,[data-state=unread]>.mark{width:4px;margin-left:7px;border-radius:2px;background:var(--line)}
[data-state=refused]>.mark,.cut::after{background:none;color:var(--bad);font:700 20px/18px var(--head);text-align:center}[data-state=refused]>.mark::before,.cut::after{content:"\\2715"}
.cut,.carry,.plain,.unsure{position:absolute;top:20px;height:6px;left:calc(var(--w)*-1 + 36px);width:calc(var(--w) - 26px)}
.carry{background:var(--pq)}.plain{top:22px;height:2px;background:var(--line)}.unsure{top:22px;height:0;border-top:2px dotted var(--dim)}
.cut{background:linear-gradient(90deg,var(--pq) 40%,transparent 40%,transparent 62%,var(--line) 62%)}.cut::after{position:absolute;left:51%;top:-6px;translate:-50% 0}
.names,.each{display:grid;grid-template-columns:repeat(var(--n),1fr);max-width:calc(var(--n)*37px)}.names{align-items:end;margin-top:6px}.names span{writing-mode:vertical-rl;rotate:180deg;font-size:13px;font-weight:400;line-height:18px}
.legend{display:flex;flex-wrap:wrap;gap:6px 22px;margin:10px 0 0;padding:0;list-style:none;font-size:14px;color:var(--dim)}.legend li{display:flex;align-items:center;gap:8px}
.counts{display:flex;flex-wrap:wrap;gap:4px 26px;margin:18px 0 22px;color:var(--dim)}.counts b{color:var(--ink);font-size:19px;margin-right:6px}
.box{display:grid;grid-template-columns:230px 1fr;gap:4px 24px;background:var(--card);border:1px solid var(--line);border-radius:6px;padding:16px 18px;margin-top:12px;scroll-margin-top:12px}
.box ul{margin:8px 0;padding-left:18px}.box:target{outline:3px solid var(--pq)}
.wave{margin:0;padding:0;list-style:none}.wave li{display:grid;grid-template-columns:34px 1fr 190px;gap:2px 14px;padding:10px 14px;border-bottom:1px solid var(--line)}.wave>li:last-child{border:0}
.wave b{font-family:var(--head);font-size:17px;text-align:right}.wave p{margin:0}details{border-top:1px solid var(--line)}summary{padding:10px 14px;cursor:pointer;color:var(--dim)}h3.when{margin:18px 0 0}
@media(max-width:700px){h1{font-size:25px}.box,.wave li{grid-template-columns:1fr}.wave b{text-align:left}main{padding:22px 14px 48px}}
"""
SCRIPT = """
document.getElementById("pick").addEventListener("change", e => {
  for (const x of document.querySelectorAll("[data-services]"))
    x.hidden = e.target.value !== "" && !JSON.parse(x.dataset.services).includes(e.target.value);
});
"""
QUEUES = {"fix-now": "Fix now", "key-exchange": "Key exchange", "signature": "Signatures"}
DECLARED = {"yes": "The configuration declares it.", "no": "The configuration does not declare it.",
            "unknown": "The configuration does not say."}
# Worst first: the order of the rows and the words for each type.
TYPES = {"blocked-upgrade": "Blocked upgrade", "silent-downgrade": "Silent downgrade", "config-drift": "Configuration drift",
         "hidden-fallback": "Hidden fallback", "dormant": "Unused import", "open-fallback": "Fallback still open"}
STATES = {"pq": "Post-quantum", "both": "Both", "old": "Classical", "ignored": "Set, but no effect", "unset": "Not set", "unread": "Not read",
          "unknown": "No answer", "refused": "Refused"}
RESULTS = {"post-quantum": "pq", "classical": "old", "refused": "refused", "unclear": "unknown"}


def _services(names):
    return f' data-services="{escape(json.dumps(sorted(names)))}"'


def _table(head, rows):
    if not rows:
        return '<p class="dim">Nothing found.</p>'
    return (f'<div class="wrap"><table><thead><tr>{"".join(f"<th>{h}</th>" for h in head)}</tr></thead>'
            f'<tbody>{"".join(rows)}</tbody></table></div>')


def _places(places):
    places = list(dict.fromkeys(places))
    shown = "<br>".join(f"<code>{escape(p)}</code>" for p in places[:SHOWN_PLACES])
    return shown + (f'<br><span class="dim">and {len(places) - SHOWN_PLACES} more</span>' if len(places) > SHOWN_PLACES else "")


def _safety(asset):
    if not asset["resolved"]:
        return '<span class="warn">Not resolved</span>'
    if asset["post_quantum"]:
        return '<span class="good">Post-quantum</span>'
    if asset["quantum_vulnerable"]:
        return '<span class="bad">Quantum-vulnerable</span>'
    return "Not affected by Shor&#x27;s algorithm"


def _days_left(certificate, now):
    return (datetime.fromisoformat(certificate["not_after"]) - now).days


def _state(names):
    strong = [n for n in names or [] if protects(n)]
    return "unset" if not names else "both" if 0 < len(strong) < len(names) else "pq" if strong else "old"


def _stations(r, scan):
    """What each view says, in the order a connection passes them: (state, detail)."""
    config = "ignored" if _state(r["config_ignored"]) in ("pq", "both") and _state(r["config_allows"]) in ("old", "unset") else _state(r["config_allows"])
    where = f'{r["governed_by"]} decides' if r["governed_by"] else r["config"] or "no configuration found"
    answered = scan["endpoints"].get(r["endpoint"]) != "no answer"
    code = "unread" if r.get("protocol") == "SSH" else _state(r["code_asks"])       # we do not look for SSH in source code
    return [(code, ""), (config, where), (_state(r["accepts"]) if answered else "unknown", r["endpoint"])]


def _path(r, scan):
    """(the four stations, the line into each of them). The line is cut where post-quantum was there before and is gone."""
    stations, able = _stations(r, scan), {c["name"] for c in scan["clients"] if c["post_quantum"]}
    got = [c["result"] for c in r["clients"] if c["client"] in able]
    last = "pq" if "post-quantum" in got else "old" if "classical" in got or "refused" in got else "unset"
    lines, carried = [], False
    for state, _ in stations + [(last, "")]:
        has = state in ("pq", "both", "ignored")
        lines.append("unsure" if state == "unknown" else "carry" if carried and (has or state == "unset" and state is not last)
                     else "cut" if carried and state == "old" else "plain")
        carried = has or carried and state in ("unset", "unknown")
    return stations, lines


def _row(r, scan, places):
    stations, lines = _path(r, scan)
    cells = "".join(
        f'<td data-state="{state}">{f"""<span class="{line}"></span>""" if n else ""}<span class="mark"></span>'
        f'<b>{STATES[state]}</b><small>{escape(detail)}</small></td>' for n, ((state, detail), line) in enumerate(zip(stations, lines)))
    gets = "".join(f'<span data-state="{RESULTS[c["result"]]}" title="{escape(c["client"])}: {c["result"]}"><span class="mark"></span>'
                   f'<span class="sr">{escape(c["client"])}: {c["result"]}</span></span>' for c in _ordered(r, scan))
    gets = f'<span class="{lines[-1]}"></span><div class="each">{gets}</div>' if gets else '<small>Not known</small>'
    wrong = "<br>".join(f'<a href="#c{n}" class="{c["type"]}">{TYPES[c["type"]]}</a>' for n, c in places if (c["service"], c["endpoint"]) == (r["service"], r["endpoint"]))
    silent, refused = stations[2][0] == "unknown", sum(c["result"] == "refused" for c in r["clients"])
    note = f'<small>Refuses {refused} of {len(r["clients"])} clients</small>' if refused else ""
    return (f'<tr{_services([r["service"] or ""])}><td>{escape(r["service"] or "not matched")}</td>{cells}<td>{gets}</td>'
            f'<td>{wrong or ("Not known" if silent else """<span class="dim">Nothing disagrees</span>""")}{note}</td></tr>')


def _ordered(r, scan):
    order = [c["name"] for c in scan["clients"]]
    return sorted(r["clients"], key=lambda c: order.index(c["client"]))


def _paths(scan):
    if not scan["routes"]:
        return '<p class="dim">No endpoint was scanned.</p>'
    places, order = list(enumerate(scan["contradictions"])), list(TYPES)

    def worst(r):
        found = [order.index(c["type"]) for _, c in places if (c["service"], c["endpoint"]) == (r["service"], r["endpoint"])]
        return "cut" not in _path(r, scan)[1], min(found, default=len(order)), r["service"] or "~"
    legend = "".join(f'<li data-state="{s}"><span class="mark"></span>{w}</li>' for s, w in (
        ("pq", "Post-quantum"), ("both", "Post-quantum and classical"), ("old", "Classical only"), ("ignored", "Post-quantum is set, but has no effect"),
        ("refused", "Refused, or the point where post-quantum is lost")))
    used = [p for p in ("TLS", "SSH") if any(r.get("protocol", "TLS") == p for r in scan["routes"])]
    return "".join(_protocol(p, scan, places, worst, len(used) > 1) for p in used) + f'<ul class="legend">{legend}</ul>'


def _protocol(protocol, scan, places, worst, titled):
    clients = [c["name"] for c in scan["clients"] if c.get("protocol", "TLS") == protocol]
    names = "".join(f"<span>{escape(c)}</span>" for c in clients)
    head = ('<th>Service</th><th class="at">Code asks for</th><th class="at">Configuration allows</th><th class="at">Endpoint accepts</th>'
            f'<th class="gets">Clients get<div class="names">{names}</div></th><th>Finding</th>')
    rows = "".join(_row(r, scan, places) for r in sorted((r for r in scan["routes"] if r.get("protocol", "TLS") == protocol), key=worst))
    title = f'<h3 class="when">{protocol} servers</h3>' if titled else ""
    return f'{title}<div class="wrap" style="--n:{len(clients) or 1}"><table class="path"><thead><tr>{head}</tr></thead><tbody>{rows}</tbody></table></div>'


def _headline(scan):
    routes = scan["routes"]
    lost = sum("cut" in _path(r, scan)[1] for r in routes)
    able = {c["name"] for c in scan["clients"] if c["post_quantum"]}
    asked = [c for r in routes for c in r["clients"] if c["result"] != "unclear"]
    now, could = sum(c["result"] == "post-quantum" for c in asked), sum(c["client"] in able for c in asked)
    silent = sorted({r["endpoint"] for r in routes if scan["endpoints"].get(r["endpoint"]) == "no answer"})
    if lost:
        title = f"{lost} of {len(routes)} services lose{'s' * (lost == 1)} post-quantum on the way from code to client"
    elif asked and now == could and not silent:
        title = "Post-quantum reaches every client that supports it"
    else:
        title = "No service is known to lose post-quantum on the way from code to client"
    if not scan["clients"]:
        lead = "No clients are recorded, so nobody knows what they get. Record one with: python -m cbomviews record NAME"
    else:
        lead = f"{now} of {len(asked)} connections are post-quantum today, " + (
            f"and {could} could be without cutting anyone off." if could > now else "which is every client that supports it.")
    if silent:
        lead += f" {len(silent)}\u00a0endpoint{'s' * (len(silent) > 1)} gave no answer."
    title = title.replace("post-quantum", '<span class="keep">post-quantum</span>')        # never break the line inside it
    return f'<h1>{title}</h1><p class="lead">{escape(lead)}</p>'


def _plan(scan):
    number = {s["key"]: n for n, s in enumerate(scan["steps"], 1)}

    def line(s):
        after = f'<span class="dim">after step {", ".join(map(str, sorted(number[n] for n in s["needs"])))}</span>' if s["needs"] else ""
        who = ", ".join(s["services"]) if len(s["services"]) < 4 else f'{len(s["services"])} services'
        return (f'<li{_services(s["services"])}><b>{number[s["key"]]}</b><div><p>{escape(s["action"])}</p><p class="dim">{escape(s["note"])}</p></div>'
                f'<div>{escape(who)}<br><span class="dim">Tier {s["tier"]}</span>{after and "<br>" + after}</div></li>')
    out = ""
    for wave in sorted({s["wave"] for s in scan["steps"]}):
        lines = [line(s) for s in scan["steps"] if s["wave"] == wave]
        more = f'<details><summary>{len(lines) - SHOWN_STEPS} more steps</summary><ol class="wave">{"".join(lines[SHOWN_STEPS:])}</ol></details>' if len(lines) > SHOWN_STEPS else ""
        when = "Can start now" if wave == 1 else f"Wave {wave}, once the steps it names are finished"
        out += f'<h3 class="when">{when}</h3><div class="wrap"><ol class="wave">{"".join(lines[:SHOWN_STEPS])}</ol>{more}</div>'
    return out or '<p class="dim">Nothing to change.</p>'


def _contradiction(n, c):
    return (f'<div class="box" id="c{n}"{_services([c["service"] or ""])}><div><h3>{TYPES[c["type"]]}</h3><p>{escape(c["service"] or "not matched")}</p>'
            f'<p class="dim">{escape(c["endpoint"] or "")}</p></div>'
            f'<div><p>{escape(c["summary"][:1].upper() + c["summary"][1:])}. {DECLARED.get(c["declared"], "")}</p>'
            f'<ul>{"".join(f"<li><code>{escape(e)}</code></li>" for e in c["evidence"])}</ul>'
            f'<p><strong>Fix:</strong> {escape(c["fix"])}</p></div></div>')


def _tier(i):
    finish = f'<br><span class="dim">India&#x27;s date: end of {i["finish_by"]}</span>' if i["finish_by"] else ""
    if i["best_tier"] == i["tier"]:
        return f'{i["tier"]}{finish}'
    return (f'{i["tier"]}{finish}<br><span class="warn">could be {i["best_tier"]}</span>'
            f'<br><span class="dim">find out: {escape(", ".join(i["missing"]).replace("_", " "))}</span>')


def _item(i):
    return (f'<tr{_services([i["service"]])}><td>{QUEUES[i["queue"]]}</td><td>{_tier(i)}</td><td>{escape(i["service"])}</td>'
            f'<td>{escape(i["name"])}</td><td>{"<br>".join(escape(r) for r in i["reasons"])}</td>'
            f'<td>{escape(i["replacement"])}</td><td>{i["score"]:.2f}</td></tr>')


def _link(r, scan, now):
    service = next((s for s in scan["services"] if s["name"] == r["service"]), {})
    known = {c["fingerprint"]: c for c in scan["certificates"]}
    certs = [f'{escape(c["subject"])}<br><span class="dim">{escape(c["key"])}, {_days_left(c, now)} days left</span>'
             for c in (known.get(f) for f in r["certificates"]) if c]
    return (f'<tr{_services([r["service"] or ""])}><td>{escape(r["service"] or "not matched")}</td>'
            f'<td>{escape(service.get("data_class") or "not supplied")}</td><td><code>{escape(r["config"] or "none")}</code></td>'
            f'<td><code>{escape(r["endpoint"])}</code><br><span class="dim">{escape(scan["endpoints"].get(r["endpoint"], ""))}</span></td>'
            f'<td>{"<br>".join(certs) or "none"}</td></tr>')


def _asset(a):
    seen = a["occurrences"]
    where = [f'{o["file"]}:{o["line"]}' if o["line"] else o["file"] for o in seen]
    return (f'<tr{_services({o["service"] for o in seen})}><td>{escape(a["name"])}</td><td>{_safety(a)}</td>'
            f'<td>{escape(", ".join(sorted({o["service"] for o in seen})))}</td><td>{_places(where)}</td><td>{a["confidence"]}</td></tr>')


def to_html(scan):
    now = datetime.fromisoformat(scan["scanned_at"])
    cards = [
        (sum(c["type"] != "open-fallback" for c in scan["contradictions"]), "contradictions"),
        (sum(c["type"] == "open-fallback" for c in scan["contradictions"]), "fallbacks still open"),
        (sum(a["quantum_vulnerable"] is True for a in scan["assets"]), "quantum-vulnerable algorithms"),
        (len(scan["assets"]), "algorithms found"),
        (sum(_days_left(c, now) <= EXPIRY_DAYS for c in scan["certificates"]), f"certificates expiring in {EXPIRY_DAYS} days"),
        (len(scan["gaps"]), "things not covered"),
    ]
    listed = lambda still_open: "".join(
        _contradiction(n, c) for n, c in enumerate(scan["contradictions"]) if (c["type"] == "open-fallback") == still_open)
    options = "".join(f'<option value="{escape(s["name"])}">{escape(s["name"])}</option>' for s in scan["services"])
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Cryptography inventory</title><style>{STYLE}</style></head><body><main>
<div class="top"><span class="dim">Cryptography inventory, scanned {now:%d %b %Y, %H:%M} UTC</span>
<label>Show service <select id="pick"><option value="">All</option>{options}</select></label></div>
{_headline(scan)}
<div class="counts">{"".join(f"<div><b>{n}</b><span>{label}</span></div>" for n, label in cards)}</div>
{_paths(scan)}
<h2>What disagrees, and how to fix it</h2>
{listed(False) or '<p class="dim">No contradictions found.</p>'}
<h2>Fallbacks still open</h2>
<p class="dim">The configuration admits these, so nothing disagrees. They are a normal stage of a migration, and it is finished once they are closed.</p>
{listed(True) or '<p class="dim">None.</p>'}
<h2>What to change first</h2>
<p class="dim">Each step names the steps it has to wait for, so that no recorded client is cut off. This supports decisions. It does not approve any production change.</p>
{_plan(scan)}
<h2>Migration backlog</h2>
<p class="dim">{" ".join(f"Tier {t}: {m} ({sum(i['tier'] == t for i in scan['items'])})." for t, m in TIER_MEANING.items())}
Quantum computers are assumed to arrive between {scan["plan"]["quantum_early"]:g} and {scan["plan"]["quantum_late"]:g}.</p>
{_table(("Queue", "Tier", "Service", "Algorithm", "Why", "Replace with", "Score"), [_item(i) for i in scan["items"]])}
<h2>What belongs together</h2>
{_table(("Service", "Data", "Configuration", "Live endpoint", "Certificate"), [_link(r, scan, now) for r in scan["routes"]])}
<h2>Every algorithm found</h2>
{_table(("Algorithm", "Status", "Services", "Where", "Confidence"), [_asset(a) for a in scan["assets"]])}
<h2>Not covered</h2>
<ul>{"".join(f"<li><code>{escape(g)}</code></li>" for g in scan["gaps"]) or "<li>Nothing.</li>"}</ul>
</main><script>{SCRIPT}</script></body></html>
"""
