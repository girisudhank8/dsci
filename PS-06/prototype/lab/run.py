"""Run the planted lab: python -m lab.run

Starts local TLS servers on 127.0.0.1, scans them and compares the result with
expected.json. Then it changes the lab twice: once with a hasty repair, and once
by following the tool's own plan. Both times it shows the difference.

The TLS servers are `openssl s_server`, not nginx. They stand in for it. The SSH servers are
real OpenSSH, and real SSH clients confirm what the tool says they get.
"""
import contextlib
import io
import json
import os
import shutil
import sys
import tomllib
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding

from cbomviews.__main__ import main
from cbomviews.config_infra import read_infrastructure
from cbomviews.config_nginx import scan_config
from cbomviews.config_ssh import scan_sshd_config
from cbomviews.identity import group_name, ssh_identities
from cbomviews.image import read_image
from lab.binaries import write_elf
from lab.images import package, write_image
from lab.keystores import PASSWORD_ENV, write_jks, write_pkcs12
from lab.ssh_server import SshServer, find_clients, find_sshd, really_gets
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
    stores = {k["file"]: [k["format"]] + [[e["alias"], e["kind"], e["key"]] for e in k["entries"]] for k in scan["keystores"]}
    problems += [] if stores == expected["keystores"] else [f"keystores: expected {expected['keystores']}, found {stores}"]
    programs = {p["file"]: [p["format"], [f"{x['name']} {x['version']}" for x in p["libraries"]], p["assets"], [h["name"] for h in p["hints"]]] for p in scan["programs"]}
    problems += [] if programs == expected["programs"] else [f"programs: expected {expected['programs']}, found {programs}"]
    print(f"\nPLANTED LAB: {len(planted & found)} of {len(planted)} planted findings found, {len(found - planted)} false alarms")
    return problems


def build_proxy(estate, groups, openssl):
    """The image of the licences proxy. The "key" is only a label around rubbish, added in one layer and deleted in the next."""
    mark = "-----{} PRIVATE KEY-----"
    site = ("server {\n  listen 443 ssl;\n  server_name licences.lab;\n  ssl_protocols TLSv1.3;\n  ssl_certificate certs/licences.pem;\n"
            f"  ssl_ecdh_curve {groups};\n  location / {{ proxy_pass http://licences:15017; }}\n}}\n")
    write_image(estate / "images" / "proxy.tar", [
        ("FROM debian:bookworm-slim", {"var/lib/dpkg/status": package(openssl + "-1")}),
        ("COPY nginx /etc/nginx", {"etc/nginx/nginx.conf": "http {\n  include /etc/nginx/conf.d/*.conf;\n}\n", "etc/nginx/conf.d/licences.conf": site}),
        ("COPY certs /etc/nginx/certs", {"etc/nginx/certs/licences.pem": (estate / "certs" / "licences.pem").read_bytes(),
                                         "etc/nginx/certs/licences.key": "\n".join((mark.format("BEGIN"), "rubbish", mark.format("END")))}),
        ("RUN rm /etc/nginx/certs/licences.key", {"etc/nginx/certs/.wh.licences.key": ""})], "registry.lab/proxy:2.1")


def follow_plan(folder, steps):
    """Write every group list the plan names into its file, exactly as given. An image is built again with the library the plan asks for."""
    settings = [s["setting"] for s in steps if s["setting"]]
    for s in [s for s in settings if ".tar!/" in s["where"]]:
        assert any(x["kind"] == "library" for x in steps)
        build_proxy(folder, s["groups"], "3.5.10")
    for setting in sorted((s for s in settings if ".tar!/" not in s["where"]), key=lambda x: -int(x["where"].rpartition(":")[2])):
        file, _, n = setting["where"].rpartition(":")
        lines, n = (folder / file).read_text(encoding="utf-8").splitlines(), int(n)
        name, groups = setting["directive"], setting["groups"]
        new = {"ssl_ecdh_curve": f"    {name} {groups};", "ssl-ecdh-curve": f'  {name}: "{groups}"',
               "ssl_policy": f'  {name} = "{groups}"'}.get(name, f"{name} {groups}")
        if lines[n - 1].split()[0].rstrip(":") == name:
            lines[n - 1] = new
        else:                               # the plan names the start of the block, so nothing is set there yet
            lines.insert(n, new)
        (folder / file).write_text("\n".join(lines) + "\n", encoding="utf-8")


def confirm_ssh(scan, live):
    """Ask real SSH clients, and compare with what the scan says they get."""
    paths, problems, checked = find_clients(), [], 0
    said = {(r["service"], c["client"]): c for r in scan["routes"] for c in r["clients"]}
    pairs = [(s, c) for s, c in said if s in live and c in paths]
    with ThreadPoolExecutor(4) as pool:
        for (service, client), true in zip(pairs, pool.map(lambda p: really_gets(paths[p[1]], live[p[0]]["port"]), pairs)):
            wanted = ssh_identities(true)[0].name if true else None
            checked += said[service, client]["group"] == wanted
            if said[service, client]["group"] != wanted:
                problems.append(f"{service}: {client} really gets {true}, but the scan says {said[service, client]['group']}")
    print(f"REAL SSH CLIENTS: {checked} of {len(pairs)} predictions confirmed")
    return problems


def configured_groups(estate, conf, port):
    """What a server that follows its file would use. In nginx.conf the first block on the port decides."""
    addresses, proxy = tomllib.loads((estate / "estate.toml").read_text(encoding="utf-8"))["addresses"], "images/proxy.tar"
    for s in read_infrastructure([estate / "infra"], estate, addresses).servers + read_image(estate / proxy, proxy, addresses).servers:
        if s.listens[0][1] == port:
            return ":".join(group_name(g.identity) for g in s.groups)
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
    for name in ("apps", "clients", "infra", "ssh"):
        shutil.copytree(LAB / name, estate / name)
    for name in ("estate.toml", "nginx.conf"):
        shutil.copy(LAB / name, estate / name)
    (estate / "certs").mkdir()
    expected = json.loads((LAB / "expected.json").read_text(encoding="utf-8"))
    ssh = expected["ssh"]
    if find_sshd():
        for part in ("contradictions", "must_be_gaps"):
            expected[part] += ssh[part]
        for part in ("client_gets", "fix_must_name"):
            expected[part] |= ssh[part]
    else:
        print("No OpenSSH 9.9 or later was found here or in WSL, so the SSH servers are left out.")
        text = (estate / "estate.toml").read_text(encoding="utf-8")
        (estate / "estate.toml").write_text("\n".join(x for x in text.splitlines() if "ssh://" not in x and not x.startswith("ssh_configs")), encoding="utf-8")
        ssh["live"] = {}
    names = [p.name for p in (LAB / "apps").iterdir()]
    with ThreadPoolExecutor(4) as pool:
        days = {"ledger": 45}
        certs = dict(zip(names, pool.map(lambda n: make_certificate(estate / "certs", n, "rsa:2048", days.get(n, 365)), names)))
    certs["claims-signing"] = make_certificate(estate / "certs", "claims-signing", "rsa:3072")
    der = lambda name: x509.load_pem_x509_certificate(certs[name][0].read_bytes()).public_bytes(Encoding.DER)
    os.environ[PASSWORD_ENV] = "for the lab only"
    write_jks(estate / "apps" / "claims" / "store" / "partners.jks", [(1, "signer", der("claims-signing")), (2, "partner", der("payments"))])
    write_pkcs12(estate / "stores" / "ledger.p12", certs["ledger"], "ledger")
    build_proxy(estate, "X25519MLKEM768:X25519", "3.0.17")
    (estate / "apps" / "archive" / "bin").mkdir()          # a program without its source: only headers, it cannot run
    (estate / "apps" / "archive" / "bin" / "stamper").write_bytes(
        write_elf(["libcrypto.so.1.1", "libc.so.6"], ["EVP_sha1", "RSA_sign", "EVP_DigestInit_ex"], bytes.fromhex("637c777bf26b6fc53001672bfed7ab76")))
    servers, conf = {}, estate / "nginx.conf"

    def serve(name, groups):
        live = expected["live"][name]
        if name in servers:
            servers[name].stop()
        servers[name] = LabServer(certs[name], groups, live["protocols"], live["port"], prefer=live.get("server_order_wins", False)).start()

    def serve_ssh(name, groups):
        if name in servers:
            servers[name].stop()
        servers[name] = SshServer(groups, ssh["live"][name]["port"]).start()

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
        with ThreadPoolExecutor(4) as pool:
            list(pool.map(lambda x: serve_ssh(x[0], x[1]["groups"]), ssh["live"].items()))
        before = scan("before")
        problems = check(before, expected)
        problems += confirm_ssh(before, ssh["live"]) if ssh["live"] else []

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
        follow_plan(estate, before["steps"])
        serve("gateway", expected["live"]["gateway"]["groups"])
        by_port = {live["port"]: name for name, live in ssh["live"].items()}
        for s in before["steps"]:
            port = int(s["key"].rpartition(":")[2]) if s["kind"] in ("align", "allow") else None
            if port in by_port:
                file = f"ssh/{by_port[port]}.conf"
                serve_ssh(by_port[port], ",".join(scan_sshd_config((estate / file).read_text(encoding="utf-8"), file).servers[0].names_in_order))
            elif port:
                serve(next(n for n, live in expected["live"].items() if live["port"] == port), configured_groups(estate, conf, port))
        with contextlib.redirect_stdout(io.StringIO()):
            after = scan("after")
        problems += confirm_ssh(after, ssh["live"]) if ssh["live"] else []
        problems += check_rehearsal(before, after, changes("after"))
    finally:
        for server in servers.values():
            server.stop()
        for key in (estate / "certs").glob("*.key"):        # throwaway keys, but never leave key material behind
            key.unlink()
        (estate / "stores" / "ledger.p12").unlink(missing_ok=True)
    print("\n" + ("\n".join(problems) if problems else "All planted answers matched, and the plan locked nobody out."))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(run())
