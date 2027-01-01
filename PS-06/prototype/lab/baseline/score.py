"""Score this tool and CBOMkit on the same source: python -m lab.baseline.score FOLDER CBOMKIT.json LABELS.txt

LABELS says where cryptography really is. An import line, or a place marked with ?, counts neither for nor against.
"""
import json
import sys
from pathlib import Path

from cbomviews.source import scan_tree


def labels(text):
    true, either, handed = set(), set(), set()
    for line in text.splitlines():
        if line and not line.startswith("#"):
            *_, file = [p for p in line.split() if not p.isdigit()]
            places = {(file, int(n)) for n in line.split() if n.isdigit()}
            (either if line[0] == "?" else true).update(places)
            handed |= places if line[0] == "=" else set()
    return true, either, handed


def score(name, found, true, either, handed, folder):
    def is_import(place):
        return (folder / place[0]).read_text(encoding="utf-8", errors="replace").splitlines()[place[1] - 1].lstrip().startswith(("from ", "import "))
    judged = {p for p in found - either if p in true or not is_import(p)}
    right = judged & true
    print(f"{name}: found {len(right)} of {len(true)} ({len(right) / len(true):.0%}), wrong {len(judged - true)}; "
          f"calls only: {len(right - handed)} of {len(true - handed)} ({len(right - handed) / len(true - handed):.0%})")
    return judged - true, true - right


def main(folder, cbomkit, truth):
    folder = Path(folder)
    true, either, handed = labels(Path(truth).read_text(encoding="utf-8"))
    packages = {f.partition("/")[0] for f, _ in true | either}
    ours = {(f.file, f.line) for p in sorted(packages) for f in scan_tree(folder / p, folder).findings}
    bom = json.loads(Path(cbomkit).read_text(encoding="utf-8"))
    theirs = {(o["location"], o["line"]) for c in bom["components"] for o in c.get("evidence", {}).get("occurrences", []) if o.get("line")}
    theirs = {p for p in theirs if p[0].partition("/")[0] in packages}
    for name, found in (("This tool", ours), ("CBOMkit  ", theirs)):
        wrong, missed = score(name, found, true, either, handed, folder)
        for title, places in (("wrong", wrong), ("missed", missed)):
            print(f"  {title}: " + (", ".join(f"{f}:{n}" for f, n in sorted(places)) or "none"))


if __name__ == "__main__":
    main(*sys.argv[1:])
