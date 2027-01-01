"""Command line: `scan` an estate, `diff` two scans, or `record` a client."""
import argparse
import json
import sys
from pathlib import Path

from .changes import compare
from .clients import Client, SshClient, record, record_ssh, save
from .dashboard import to_html
from .export import to_cyclonedx
from .rank import TIER_MEANING
from .scan import EstateError, run_scan


def _who(services):
    return ", ".join(services) if len(services) < 4 else f"{len(services)} services"


def show_scan(scan):
    still_open = [c for c in scan["contradictions"] if c["type"] == "open-fallback"]
    for title, found in (("CONTRADICTIONS", [c for c in scan["contradictions"] if c not in still_open]), ("FALLBACKS STILL OPEN", still_open)):
        print(f"\n{title} ({len(found)})")
        for c in found:
            declared = {"yes": " (the configuration declares it)", "no": " (the configuration does NOT declare it)",
                        "unknown": " (cannot tell if it is declared)"}.get(c["declared"], "")
            print(f"\n  {c['type']}  {c['service'] or 'unmatched'}  {c['endpoint'] or ''}\n    {c['summary']}{declared}")
            for e in c["evidence"]:
                print(f"      - {e}")
            print(f"    Fix: {c['fix']}")
    print(f"\nMIGRATION PLAN ({len(scan['steps'])} steps)")
    names = {s["key"]: n for n, s in enumerate(scan["steps"], 1)}
    for wave in sorted({s["wave"] for s in scan["steps"]}):
        print(f"\n  Wave {wave}" + (", nothing has to happen first" if wave == 1 else ""))
        for s in (s for s in scan["steps"] if s["wave"] == wave):
            print(f"    {names[s['key']]}. [tier {s['tier']}] {s['action']}  ({_who(s['services'])})")
            if s["needs"]:
                print(f"       After step {', '.join(map(str, sorted(names[n] for n in s['needs'])))}")
    print(f"\nBACKLOG ({len(scan['items'])})")
    for tier, meaning in TIER_MEANING.items():
        found = [i["service"] for i in scan["items"] if i["tier"] == tier]
        print(f"  tier {tier} ({meaning}): {len(found)} in {len(set(found))} services")
    for i in scan["items"]:
        print(f"\n  [{i['queue']}] tier {i['tier']}  {i['service']}: {i['name']}  (score {i['score']:.2f}, "
              f"confidence {i['confidence']}, seen in {', '.join(i['views'])})")
        print(f"    Why: {' | '.join(i['reasons'])}\n    Replace with: {i['replacement']}"
              + (f"\n    India's date: end of {i['finish_by']}" if i["finish_by"] else ""))
        if i["best_tier"] != i["tier"]:
            print(f"    Could be tier {i['best_tier']}. Find out: {', '.join(i['missing'])}")
    print(f"\nNOT COVERED ({len(scan['gaps'])})")
    for g in scan["gaps"]:
        print(f"  - {g}")


def show_changes(d):
    if not any(v for k, v in d.items() if k != "protected"):
        print("No changes.")
    for text in d["locked_out"]:
        print(f"LOCKED OUT: {text}")
    for text in d["progress"]:
        print(f"progress: {text}")
    for name in ("opened", "closed", "unconfirmed", "added", "removed"):
        for key in d[name]:
            print(f"{name}: {key}")
    for m in d["moved"]:
        print(f"moved: {m['key']} from tier {m['from']} to tier {m['to']} because {', '.join(m['why'])}")
    if d["protected"]:
        p = d["protected"]
        print(f"Post-quantum connections: {p['before']} before, {p['after']} now, of {p['of']} pairs of client and service")


def record_client(args):
    to = "ssh -p {} 127.0.0.1" if args.ssh else "https://127.0.0.1:{}"
    tell = lambda port: print(f"Connect the client to {to.format(port)} now. It will report an error, which is expected.", flush=True)
    try:
        if args.ssh:
            client = SshClient(args.name, record_ssh(args.port, args.wait, tell))
        else:
            heard = Client(args.name, record(args.port, args.wait, tell))
            client = Client(args.name, heard.addressed_to(None)[5:])    # do not keep the site it asked for, or an old session
    except TimeoutError:
        raise ValueError("no client connected in time") from None
    path = Path(args.out) / f"{args.name}.hello"
    save(client, path, f"First message of {args.name}, recorded on loopback. Public values only.")
    print(f"Wrote {path}. It offers: {', '.join(sorted(i.name.removesuffix(' key-exchange') for i in client.offers))}")
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(prog="cbomviews", description="Find where code, configuration and endpoints disagree.")
    commands = parser.add_subparsers(dest="command", required=True)
    scan = commands.add_parser("scan", help="scan an estate and write its results")
    scan.add_argument("estate")
    scan.add_argument("--out", help="folder for scan.json, cbom.json and dashboard.html")
    diff = commands.add_parser("diff", help="compare two scan.json files")
    diff.add_argument("old")
    diff.add_argument("new")
    diff.add_argument("--fail-on-new", action="store_true", help="exit 1 if a new contradiction appeared or a client was locked out (for CI)")
    listen = commands.add_parser("record", help="record how a real client opens a TLS or SSH connection")
    listen.add_argument("name")
    listen.add_argument("--ssh", action="store_true", help="the client speaks SSH")
    listen.add_argument("--out", default=".", help="folder for NAME.hello")
    listen.add_argument("--port", type=int, default=0)
    listen.add_argument("--wait", type=float, default=60, help="seconds to wait for the client")
    args = parser.parse_args(argv)
    try:
        if args.command == "record":
            return record_client(args)
        if args.command == "scan":
            result = run_scan(args.estate)
            show_scan(result)
            if args.out:
                out = Path(args.out)
                out.mkdir(parents=True, exist_ok=True)
                (out / "scan.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
                (out / "cbom.json").write_text(json.dumps(to_cyclonedx(result), indent=2), encoding="utf-8")
                (out / "dashboard.html").write_text(to_html(result), encoding="utf-8")
                print(f"\nWrote scan.json, cbom.json and dashboard.html to {out}")
            return 0
        d = compare(*(json.loads(Path(p).read_text(encoding="utf-8")) for p in (args.old, args.new)))
        show_changes(d)
        return 1 if args.fail_on_new and (d["opened"] or d["locked_out"]) else 0
    except (EstateError, OSError, ValueError) as error:         # ValueError covers broken JSON too
        print(f"error: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
