"""Run the planted lab: python -m lab.run

Starts local TLS servers on 127.0.0.1, scans them and compares the result with
expected.json. Then it changes the lab twice: once with a hasty repair, and once
by following the tool's own plan. Both times it shows the difference.

The servers are `openssl s_server`, not nginx. They stand in for it.
"""
import contextlib
import io
import json
import shutil
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from cbomviews.__main__ import main
from cbomviews.config_nginx import scan_config
from lab.tls_server import LabServer, find_openssl, make_certificate

LAB = Path(__file__).parent
WORK = LAB / "out"


def check(scan, expected):
    """Compare with the planted answers. Returns the list of problems."""
    found = {(c["type"], c["service"], c["endpoint"], c["declared"]) for c in scan["contradictions"]}
    planted = {tuple(c) for c in expected["contradictions"]}
    problems = [f"missed: {m}" for m in sorted(planted - found, key=str)]
    problems += [f"false alarm: {m}" for m in sorted(found - planted, key=str)]
    problems += [f"gap not reported: {g}" for g in expected["must_be_gaps"] if not any(g in x for x in scan["gaps"])]
    one = expected["one_identity"]
    asset = next((a for a in scan["assets"] if a["name"] == one["name"]), {"occurrences": []})
    lines = {o["line"] for o in asset["occurrences"] if o["service"] == one["service"] and o["view"] == "code"}
    if len(lines) != one["code_lines"]:
        problems.append(f"{one['name']} has {len(lines)} code lines, expected {one['code_lines']}")
    both = expected["one_identity_across_languages"]
    asset = next((a for a in scan["assets"] if a["name"] == both["name"]), {"occurrences": []})
    absent = set(both["files"]) - {o["file"] for o in asset["occurrences"]}
    problems += [f"{both['name']} was not found in {f}" for f in sorted(absent)]
    for service, words in expected["fix_must_name"].items():
        if not any(words in c["fix"] for c in scan["contradictions"] if c["service"] == service):
            problems.append(f"{service}: no fix says '{words}'")
    for service, wanted in expected["client_gets"].items():
        got = {c["client"]: c["result"] for r in scan["routes"] if r["service"] == service for c in r["clients"]}
        problems += [f"{service}: {c} should get {w}, got {got.get(c)}" for c, w in wanted.items() if got.get(c) != w]
    for service, names in expected["code_assets"].items():
        seen = {a["name"] for a in scan["assets"] for o in a["occurrences"] if o["service"] == service and o["view"] == "code"}
        problems += [f"{service} code: expected {sorted(names)}, found {sorted(seen)}"] if seen != set(names) else []
    print(f"\nPLANTED LAB: {len(planted & found)} of {len(planted)} planted findings found, {len(found - planted)} false alarms")
    return problems


def follow_plan(conf, steps):
    """Write every group list the plan names into nginx.conf, exactly as given."""
    lines = conf.read_text(encoding="utf-8").splitlines()
    for setting in sorted((s["setting"] for s in steps if s["setting"]), key=lambda x: -int(x["where"].rpartition(":")[2])):
        n = int(setting["where"].rpartition(":")[2])
        new = f"    ssl_ecdh_curve {setting['groups']};"
        if lines[n - 1].split()[0] == "ssl_ecdh_curve":
            lines[n - 1] = new
        else:                               # the plan names the start of the block, so nothing is set there yet
            lines.insert(n, new)
    conf.write_text("\n".join(lines) + "\n", encoding="utf-8")


def configured_groups(conf, port):
    """What a server that follows nginx.conf would use: the first block on the port decides."""
    blocks = scan_config(conf.read_text(encoding="utf-8"), conf.name).servers
    line = next(b for b in blocks if any(p == port for _, p, _ in b.listens)).groups[0].line
    return conf.read_text(encoding="utf-8").splitlines()[line - 1].split()[1].rstrip(";")


def check_rehearsal(before, after, diff_result):
    """The plan must protect every client that is able, and must not cut anyone off."""
    problems = ["the plan made the CI step fail"] if diff_result else []
    able = {c["name"] for c in before["clients"] if c["post_quantum"]}
    for r in after["routes"]:
        for c in r["clients"]:
            if c["client"] in able and c["result"] != "post-quantum":
                problems.append(f"plan: {c['client']} still gets {c['result']} at {r['service'] or r['endpoint']}")
    left = [c["key"] for c in after["contradictions"] if c["type"] not in ("open-fallback", "hidden-fallback", "dormant")]
    return problems + [f"plan: {k} is still open" for k in left]


def run():
    if not find_openssl():
        sys.exit("The lab needs OpenSSL 3.5 or later. Set OPENSSL to its path.")
    if WORK.exists():
        shutil.rmtree(WORK)
    estate = WORK / "estate"
    for name in ("apps", "clients"):
        shutil.copytree(LAB / name, estate / name)
    for name in ("estate.toml", "nginx.conf"):
        shutil.copy(LAB / name, estate / name)
    (estate / "certs").mkdir()
    expected = json.loads((LAB / "expected.json").read_text(encoding="utf-8"))
    names = [p.name for p in (LAB / "apps").iterdir()]
    with ThreadPoolExecutor(4) as pool:
        days = {"ledger": 45}
        certs = dict(zip(names, pool.map(lambda n: make_certificate(estate / "certs", n, "rsa:2048", days.get(n, 365)), names)))
    servers, conf = {}, estate / "nginx.conf"

    def serve(name, groups):
        live = expected["live"][name]
        if name in servers:
            servers[name].stop()
        servers[name] = LabServer(certs[name], groups, live["protocols"], live["port"], prefer=live.get("server_order_wins", False)).start()

    def scan(name):
        main(["scan", str(estate / "estate.toml"), "--out", str(WORK / name)])
        return json.loads((WORK / name / "scan.json").read_text(encoding="utf-8"))

    def changes(name):
        print("\nCHANGES since the first scan")
        code = main(["diff", str(WORK / "before" / "scan.json"), str(WORK / name / "scan.json"), "--fail-on-new"])
        print(f"The CI step {'FAILS' if code else 'passes'}.")
        return code

    try:
        for name, live in expected["live"].items():
            serve(name, live["groups"])
        before = scan("before")
        problems = check(before, expected)

        print("\n=== A hasty repair: payments allows only post-quantum. The gateway server is stopped too. ===")
        original = conf.read_text(encoding="utf-8")
        conf.write_text(original.replace("X25519:prime256v1", "X25519MLKEM768"), encoding="utf-8")
        serve("payments", "X25519MLKEM768")
        servers["gateway"].stop()
        with contextlib.redirect_stdout(io.StringIO()):
            scan("hasty")
        if not changes("hasty"):
            problems.append("the hasty repair locks clients out, but the CI step passed")

        print("\n=== The same lab, now following the first steps of the plan ===")
        conf.write_text(original, encoding="utf-8")
        follow_plan(conf, before["steps"])
        serve("gateway", expected["live"]["gateway"]["groups"])
        for s in before["steps"]:
            if s["kind"] in ("align", "allow"):
                port = int(s["key"].rpartition(":")[2])
                serve(next(n for n, live in expected["live"].items() if live["port"] == port), configured_groups(conf, port))
        with contextlib.redirect_stdout(io.StringIO()):
            after = scan("after")
        problems += check_rehearsal(before, after, changes("after"))
    finally:
        for server in servers.values():
            server.stop()
        for key in (estate / "certs").glob("*.key"):        # throwaway keys, but never leave key material behind
            key.unlink()
    print("\n" + ("\n".join(problems) if problems else "All planted answers matched, and the plan locked nobody out."))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(run())
