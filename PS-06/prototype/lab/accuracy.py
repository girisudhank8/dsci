"""Precision and recall per source type, on examples planted by somebody who did not write the rules.

    python -m lab.accuracy new FOLDER      make an empty example to fill in
    python -m lab.accuracy check FOLDER    look for typing mistakes in truth.csv (shows nothing that the tool finds)
    python -m lab.accuracy seal FOLDER     fix the answers before anyone sees a result
    python -m lab.accuracy run FOLDER      start the servers, scan, and score

How to plant is explained in PS-06/accuracy-test.md.
"""
import csv
import hashlib
import json
import math
import re
import sys
import tomllib
from contextlib import redirect_stdout
from dataclasses import dataclass, field
from datetime import date
from io import StringIO
from pathlib import Path

from cbomviews.__main__ import main as cbomviews
from cbomviews.identity import HASHES, JAVA_CIPHERS, PQ_GROUPS, PQC
from lab.ssh_server import SshServer, find_sshd
from lab.tls_server import LabServer, make_certificate

SUFFIX = {".py": "python", ".java": "java", ".go": "go"}
TYPES = (*SUFFIX.values(), "configuration", "infrastructure", "endpoint", "certificate", "keystore", "image", "binary")
WITH_LINE = {*SUFFIX.values(), "configuration", "infrastructure"}
MADE = ("out", "certs", "seal.txt", "results.md")                # written by the commands here, so not part of the seal
ENOUGH = 30
SAME = lambda text: re.sub(r"[^a-z0-9/+]", "", text.lower())
KNOWN = {SAME(w) for w in (*HASHES.values(), *JAVA_CIPHERS.values(), *PQ_GROUPS.values(), *PQC, "RSA", "DSA", "DH", "EC", "ECDH", "ECDSA", "EdDSA", "HMAC", "UMAC", "Ed25519",
                           "Ed448", "X25519", "X448", "P-256", "P-384", "P-521", "secp256k1", "X25519SNTRUP761", "PBKDF2", "HKDF", "scrypt", "bcrypt", "Argon2id", "Argon2i", "CMAC", "Poly1305")}


class Mistake(Exception):
    """Something the person who plants has to correct."""


@dataclass(frozen=True)
class Row:
    type: str
    place: str
    line: int | None
    what: str
    either: bool

    def __str__(self):
        return f"{self.place}{f':{self.line}' if self.line else ''} {self.what}"


@dataclass
class Score:
    planted: int = 0
    found: int = 0
    reported: int = 0
    right: int = 0
    missed: list = field(default_factory=list)
    wrong: list = field(default_factory=list)


def _known(what):
    word = SAME(what)
    return word in KNOWN or any(word.startswith(k) and re.fullmatch(r"p?\d+", word[len(k):]) for k in KNOWN - {"md5", "md4", "md2"}) or word.startswith("library")


def read_truth(folder):
    rows = []
    with open(Path(folder) / "truth.csv", encoding="utf-8-sig", newline="") as file:
        for n, r in enumerate(csv.DictReader(file), 2):
            r = {k: (v or "").strip() for k, v in r.items() if k}
            if not any(r.values()):
                continue
            kind, place, line, what = r.get("type", "").lower(), r.get("place", "").replace("\\", "/"), r.get("line", ""), r.get("what", "")
            bare = what.lstrip("? ")
            problem = (f"type '{kind}' is not one of {', '.join(TYPES)}" if kind not in TYPES else "the column 'what' is empty" if not bare
                       else f"'{bare}' is not a name we know. Check the spelling in the list in accuracy-test.md" if not _known(bare) else
                       f"{place} needs a line number" if kind in WITH_LINE and not line.isdigit() else None)
            file_part = Path(folder) / place.partition("!/")[0]
            if not problem and kind != "endpoint":
                made = kind == "certificate" and place.startswith("certs/")         # made when the servers start
                if not file_part.is_file() and not made:
                    problem = f"{place} does not exist"
                elif kind in WITH_LINE and int(line) > len(file_part.read_text(encoding="utf-8", errors="replace").splitlines()):
                    problem = f"{place} has no line {line}"
            if problem:
                raise Mistake(f"truth.csv row {n}: {problem}")
            rows.append(Row(kind, place, int(line) if line else None, bare, what.startswith("?")))
    return rows


def same(what, asset):
    """"RSA" stands for every RSA size, and "RSA-2048" only for that one. "X25519" is not "X25519MLKEM768"."""
    family, params = asset["family"], asset["params"] or ""
    return SAME(what) in {SAME(x) for x in (asset["name"], family, family + params, params) if x}


def _found(scan):
    """{(type, place, line, what the tool says, only an import): asset}"""
    found = {}
    for asset in scan["assets"]:
        for o in asset["occurrences"]:
            suffix, view = Path(o["file"]).suffix.lower(), o["view"]
            kind = "image" if "!/" in o["file"] else SUFFIX.get(suffix, "python") if view == "code" else view
            if kind == "config":
                kind = "infrastructure" if suffix in (".yaml", ".yml", ".tf", ".json") else "configuration"
            place = o["file"].partition("#")[0]
            found[kind, place, o["line"] if kind in WITH_LINE | {"image"} else None, asset["name"], o["evidence"] == "linked"] = asset
    for kind, things in (("image", scan["images"]), ("binary", scan["programs"])):
        for thing in things:
            for x in thing["libraries"]:
                name = f"library {x['name']} {x['version']}".strip()
                found[kind, thing["file"], None, name, False] = {"name": name, "family": f"library {x['name']}", "params": x["version"]}
    return found


def _is_import(folder, place, line):
    lines = (Path(folder) / place).read_text(encoding="utf-8", errors="replace").splitlines()
    return bool(re.match(r'\s*(?:from|import)\b|\s*(?:[\w.]+\s+)?"[\w./-]+"\s*$', lines[line - 1]))


def score(rows, scan, folder):
    """A planted row is found if the tool names it at that place. A report is right if a row stands behind it."""
    found, scores = _found(scan), {}
    fits = lambda row, key: (row.type, row.place) == key[:2] and row.line in (None, key[2]) and same(row.what, found[key])
    for row in rows:
        s = scores.setdefault(row.type, Score())
        if row.either:
            continue
        s.planted += 1
        if any(fits(row, key) for key in found):
            s.found += 1
        else:
            s.missed.append(str(row))
    for key in found:
        kind, place, line, name, linked = key
        behind = [row for row in rows if fits(row, key)]
        if behind and all(row.either for row in behind) or not behind and linked and _is_import(folder, place, line):
            continue
        s = scores.setdefault(kind, Score())
        s.reported += 1
        if behind:
            s.right += 1
        else:
            s.wrong.append(f"{place}{f':{line}' if line else ''} {name}")
    return scores


def interval(right, total, z=1.96):
    """Wilson's 95% interval: what the real share may be, given so few examples."""
    if not total:
        return None
    p, d = right / total, 1 + z * z / total
    middle, width = (p + z * z / (2 * total)) / d, z * math.sqrt(p * (1 - p) / total + z * z / (4 * total * total)) / d
    return max(0.0, middle - width), min(1.0, middle + width) if right < total else 1


def _files(folder):
    folder = Path(folder)
    return {p.relative_to(folder).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(folder.rglob("*"))
            if p.is_file() and p.relative_to(folder).parts[0] not in MADE and "__pycache__" not in p.parts}


def seal(folder):
    file = Path(folder) / "seal.txt"
    if file.exists():
        raise Mistake("this folder is already sealed. Plant a new folder instead of changing this one")
    read_truth(folder)
    file.write_text("".join(f"{digest}  {name}\n" for name, digest in _files(folder).items()), encoding="utf-8")


def check_seal(folder):
    file = Path(folder) / "seal.txt"
    if not file.exists():
        raise Mistake(f"this folder is not sealed yet. First run: python -m lab.accuracy seal {folder}")
    sealed = {name: digest for digest, _, name in (x.partition("  ") for x in file.read_text(encoding="utf-8").splitlines())}
    now = _files(folder)
    if changed := sorted(n for n in sealed.keys() | now.keys() if sealed.get(n) != now.get(n)):
        raise Mistake(f"changed after the seal: {', '.join(changed)}. The result would not count, so plant a new folder")


def _share(right, total, nothing):
    if not total:
        return nothing
    low, high = interval(right, total)
    return f"{right / total:.0%} ({low:.0%} to {high:.0%})"


def report(folder, scores):
    """Adds this run to results.md and returns its text. Every run stays in the file."""
    file = Path(folder) / "results.md"
    before = file.read_text(encoding="utf-8") if file.exists() else "# Accuracy results\n"
    run = before.count("\n## ") + 1
    digest = hashlib.sha256((Path(folder) / "seal.txt").read_bytes()).hexdigest()[:16]
    lines = [f"\n## {'First run' if run == 1 else f'Run {run}'}, {date.today():%d %B %Y}, seal {digest}", ""]
    if run > 1:
        lines += ["This is not an independent result. The first run showed the mistakes, and the tool may have been changed since.", ""]
    lines += ["| Source type | Planted | Precision (95% interval) | Recall (95% interval) |", "|---|---|---|---|"]
    lines += [f"| {t} | {scores[t].planted} | {_share(scores[t].right, scores[t].reported, 'nothing reported')} | {_share(scores[t].found, scores[t].planted, 'nothing planted')} |"
              for t in TYPES if t in scores]
    if few := [t for t in TYPES if t in scores and scores[t].planted < ENOUGH]:
        lines += ["", f"These types have fewer than {ENOUGH} planted examples, so their intervals are wide: {', '.join(few)}."]
    for title, pick in (("Missed", "missed"), ("Wrong", "wrong")):
        lines += ["", f"{title}:", ""] + ([f"- {t}: `{x}`" for t in TYPES if t in scores for x in getattr(scores[t], pick)] or ["- none"])
    text = "\n".join(lines) + "\n"
    file.write_text(before + text, encoding="utf-8")
    return text


def new(folder):
    folder = Path(folder)
    if folder.exists() and any(folder.iterdir()):
        raise Mistake(f"{folder} is not empty")
    (folder / "apps").mkdir(parents=True)
    (folder / "truth.csv").write_text("type,place,line,what,note\n", encoding="utf-8")
    (folder / "servers.toml").write_text(
        "# Servers that `run` starts on this computer. Certificates are made in certs/ when they are missing.\n"
        '# [[tls]]\n# port = 18501\n# groups = "X25519:P-256"\n# protocols = ["TLSv1.2", "TLSv1.3"]\n# certificate = "shop"        # certs/shop.pem\n# key = "rsa:2048"\n\n'
        '# [[ssh]]\n# port = 18551\n# groups = "curve25519-sha256,ecdh-sha2-nistp256"\n', encoding="utf-8")
    (folder / "estate.toml").write_text(
        'configs = []                # nginx files\nssh_configs = []            # sshd files\ninfrastructure = []         # Kubernetes and Terraform files or folders\n'
        'images = []                 # files made with: docker save NAME -o FILE\nendpoints = []              # "127.0.0.1:18501", or "ssh://127.0.0.1:18551"\n\n'
        '# [[services]]\n# name = "shop"\n# source = "apps/shop"\n# keystores = []\n# programs = []\n', encoding="utf-8")


def run(folder):
    check_seal(folder)
    folder = Path(folder)
    rows = read_truth(folder)
    file = folder / "servers.toml"
    wanted = tomllib.loads(file.read_text(encoding="utf-8")) if file.exists() else {}
    if wanted.get("ssh") and not find_sshd():
        raise Mistake("servers.toml names SSH servers, but no OpenSSH 9.9 or later was found here or in WSL")
    (folder / "certs").mkdir(exist_ok=True)
    servers = []
    try:
        for s in wanted.get("tls", []):
            pair = [folder / "certs" / f"{s['certificate']}.{x}" for x in ("pem", "key")]
            if not all(p.exists() for p in pair):
                make_certificate(folder / "certs", s["certificate"], s.get("key", "rsa:2048"))
            servers.append(LabServer(pair, s["groups"], tuple(s.get("protocols", ["TLSv1.3"])), s["port"]).start())
        servers += [SshServer(s["groups"], s["port"]).start() for s in wanted.get("ssh", [])]
        with redirect_stdout(StringIO()):
            cbomviews(["scan", str(folder / "estate.toml"), "--out", str(folder / "out")])
    finally:
        for s in servers:
            s.stop()
    return report(folder, score(rows, json.loads((folder / "out" / "scan.json").read_text(encoding="utf-8")), folder))


def main(arguments):
    if len(arguments) != 2 or arguments[0] not in ("new", "check", "seal", "run"):
        sys.exit(__doc__)
    command, folder = arguments
    try:
        if command == "new":
            new(folder)
            print(f"Made {folder}. How to fill it in: PS-06/accuracy-test.md")
        elif command == "check":
            rows = read_truth(folder)
            print("\n".join(f"{t}: {n} planted" for t in TYPES if (n := sum(r.type == t and not r.either for r in rows))) or "truth.csv has no rows yet")
        elif command == "seal":
            seal(folder)
            print("Sealed. Commit the folder now, before the first run, so that the date proves the order.")
        else:
            print(run(folder))
    except (Mistake, FileNotFoundError) as error:
        sys.exit(f"{error}")


if __name__ == "__main__":
    main(sys.argv[1:])
