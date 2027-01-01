"""Scan every source file of one service. Each language has its own module."""
import ast
import re
from pathlib import Path

from .binary import read_file
from .model import SourceResult
from . import source_go
from .source_java import scan_files, spring_port
from .source_python import scan_source

NOT_READ = (".js", ".ts", ".c", ".cc", ".cpp", ".rs", ".rb", ".php", ".cs", ".kt", ".scala")


# Which library an import names. Its version is not in the source code.
LIBRARIES = {
    ".py": (("hashlib|hmac|ssl|secrets", "Python standard library"), ("cryptography", "cryptography (Python)"), ("Crypto|Cryptodome", "PyCryptodome"),
            ("nacl", "PyNaCl"), ("jwt", "PyJWT"), ("jose", "python-jose"), ("authlib", "Authlib"), ("joserfc", "joserfc"), ("OpenSSL", "pyOpenSSL"),
            ("paramiko", "Paramiko"), ("rsa", "rsa (Python)"), ("ecdsa", "ecdsa (Python)"), ("oqs", "liboqs-python")),
    ".java": ((r"javax?\.(?:security|crypto|net\.ssl)|javax\.(?:crypto|net)", "Java standard library"), (r"org\.bouncycastle", "Bouncy Castle"),
              (r"io\.jsonwebtoken", "JJWT"), (r"com\.nimbusds", "Nimbus JOSE"), (r"com\.auth0\.jwt", "java-jwt")),
    ".go": (("crypto", "Go standard library"), (r"golang\.org/x/crypto", "golang.org/x/crypto"), (r"github\.com/cloudflare/circl", "CIRCL"),
            (r"github\.com/golang-jwt/jwt", "golang-jwt")),
}
COMMENT = re.compile(r"/\*.*?\*/", re.S)


def libraries_in(text, suffix):
    """[(library, line)] for the first import of each crypto library."""
    if suffix == ".py":
        try:
            nodes = [n for n in ast.walk(ast.parse(text)) if isinstance(n, (ast.Import, ast.ImportFrom))]
        except (SyntaxError, ValueError):
            return []           # the scanner reports this file as a gap
        names = [(n.lineno, name) for n in nodes for name in ([a.name for a in n.names] if isinstance(n, ast.Import) else [] if n.level else [n.module])]
    else:
        text = COMMENT.sub(lambda m: "\n" * m[0].count("\n"), text)
        pattern = r"^\s*import\s+(?:static\s+)?([\w.]+)" if suffix == ".java" else r'^\s*(?:import\s+)?(?:[\w.]+\s+)?"([\w./-]+)"\s*(?://.*)?$'
        names = [(text.count("\n", 0, m.start(1)) + 1, m[1]) for m in re.finditer(pattern, text, re.M)]
    found = {}
    for line, name in sorted(names):
        for start, library in LIBRARIES[suffix]:
            if re.match(rf"(?:{start})(?![\w-])", name):
                found.setdefault(library, line)
    return list(found.items())


def scan_tree(folder, base=None):
    """Paths are shown relative to `base`. Languages we cannot read are listed as gaps."""
    folder, total, java = Path(folder), SourceResult(), {}
    go = {}
    base = Path(base or folder)

    def add(part):
        total.findings.extend(part.findings)
        total.listens.extend(part.listens)
        total.gaps.extend(part.gaps)

    for path in sorted(p for p in folder.rglob("*") if p.is_file()):
        shown, read = path.relative_to(base).as_posix(), lambda: path.read_text(encoding="utf-8", errors="replace")
        if path.suffix in LIBRARIES and "vendor" not in Path(shown).parts and not path.name.endswith("_test.go"):
            total.libraries += [(library, shown, line) for library, line in libraries_in(read(), path.suffix)]
        if path.suffix == ".py":
            add(scan_source(read(), shown))
        elif path.suffix == ".java":
            java[shown] = read()
        elif path.suffix == ".go":
            if "vendor" in Path(shown).parts:
                total.gaps.append(f"{shown}: copied packages in vendor/ are not read")
            elif not path.name.endswith("_test.go"):        # tests are not part of the program
                go[shown] = read()
        elif path.name.startswith("application") and path.suffix == ".properties":
            add(spring_port(read(), shown))
        elif path.name.startswith("application") and path.suffix in (".yml", ".yaml"):
            total.gaps.append(f"{shown}: Spring settings in YAML are not read, so a port set there is not known")
        elif path.suffix in NOT_READ:
            total.gaps.append(f"{shown}: {path.suffix[1:]} source is not scanned by this prototype")
        elif program := read_file(path, shown):
            total.programs.append(program)
    if java:
        add(scan_files(java))       # all files together, because constants and wrappers cross files
    if go:
        add(source_go.scan_files(go))
    return total
