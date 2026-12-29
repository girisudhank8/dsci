"""Scan every source file of one service. Each language has its own module."""
from pathlib import Path

from .model import SourceResult
from .source_java import scan_files, spring_port
from .source_python import scan_source

NOT_READ = (".go", ".js", ".ts", ".c", ".cc", ".cpp", ".rs", ".rb", ".php", ".cs", ".kt", ".scala")


def scan_tree(folder, base=None):
    """Paths are shown relative to `base`. Languages we cannot read are listed as gaps."""
    folder, total, java = Path(folder), SourceResult(), {}
    base = Path(base or folder)

    def add(part):
        total.findings.extend(part.findings)
        total.listens.extend(part.listens)
        total.gaps.extend(part.gaps)

    for path in sorted(p for p in folder.rglob("*") if p.is_file()):
        shown, read = path.relative_to(base).as_posix(), lambda: path.read_text(encoding="utf-8", errors="replace")
        if path.suffix == ".py":
            add(scan_source(read(), shown))
        elif path.suffix == ".java":
            java[shown] = read()
        elif path.name.startswith("application") and path.suffix == ".properties":
            add(spring_port(read(), shown))
        elif path.name.startswith("application") and path.suffix in (".yml", ".yaml"):
            total.gaps.append(f"{shown}: Spring settings in YAML are not read, so a port set there is not known")
        elif path.suffix in NOT_READ:
            total.gaps.append(f"{shown}: {path.suffix[1:]} source is not scanned by this prototype")
    if java:
        add(scan_files(java))       # all files together, because constants and wrappers cross files
    return total
