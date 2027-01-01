"""Read TLS settings from nginx configuration, with the line each one came from."""
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

from .identity import group_identity, parse_group_list
from .model import Finding

DEFAULT_PROTOCOLS = ["TLSv1.2", "TLSv1.3"]      # nginx documentation, since 1.23.4


@dataclass
class ServerBlock:
    file: str
    line: int
    listens: list = field(default_factory=list)         # (address, port, uses TLS)
    default_for: list = field(default_factory=list)     # (address, port) where it is marked default_server
    names: list = field(default_factory=list)
    protocols: list = field(default_factory=lambda: list(DEFAULT_PROTOCOLS))
    protocols_at: str = "nginx default"
    groups: list | None = None                          # None means "nginx or OpenSSL default"
    misplaced: list = field(default_factory=list)       # group names in ssl_ciphers, where they do nothing
    targets: list = field(default_factory=list)         # (host, port) behind proxy_pass
    certificates: list = field(default_factory=list)
    protocol: str = "TLS"
    also: list = field(default_factory=list)            # SSH: ciphers, MACs and host keys the file names
    words: object = None                                # model.Protocol, if this is not an nginx or sshd file
    policy: str | None = None                           # AWS: the named policy that stands for the group list
    better_policy: str | None = None                    # AWS: the nearest post-quantum policy
    better_groups: list = field(default_factory=list)   # AWS: what that policy offers
    library: object = None                              # image.Library this server runs on, if it comes from an image
    folder: object = None                               # where its certificate files are
    names_in_order: list = field(default_factory=list)  # SSH: KexAlgorithms exactly as written

    @property
    def where(self):
        return f"{self.file}:{self.line}"


@dataclass
class ConfigResult:
    servers: list = field(default_factory=list)
    gaps: list = field(default_factory=list)


@dataclass
class _Directive:
    name: str
    args: list
    file: str
    line: int
    block: list | None = None


TOKEN = re.compile(r"""(?P<skip>\s+|\#[^\n]*)|(?P<quoted>"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')|(?P<mark>[{};])"""
                   r"""|(?P<word>(?:\\.|\$\{[^}]*\}|[^\s{};"'\\])+)|(?P<other>.)""", re.S)


def _tokens(text):
    line = 1
    for m in TOKEN.finditer(text):
        if m.lastgroup != "skip":
            yield m.group(), m.lastgroup, line
        line += m.group().count("\n")


def _parse(tokens, file, gaps, depth=0):
    out, words, start = [], [], 0
    for text, kind, line in tokens:
        if kind == "mark" and text == "}":
            if depth == 0:
                gaps.append(f"{file}:{line}: unexpected '}}'")
                continue
            return out
        if kind == "mark":
            block = _parse(tokens, file, gaps, depth + 1) if text == "{" else None
            if words:
                out.append(_Directive(words[0], words[1:], file, start, block))
            words = []
            continue
        if not words:
            start = line
        words.append(text[1:-1] if kind == "quoted" else text)
    if depth:
        gaps.append(f"{file}: a block is not closed")
    return out


class Folder:
    """Finds the files that an include line names. Only files below this folder are read."""
    def __init__(self, path):
        self.path = Path(path)

    def find(self, pattern):
        if not pattern or pattern[0] in "/\\" or Path(pattern).is_absolute():
            return
        for f in sorted(self.path.glob(pattern)):
            if f.is_file() and f.resolve().is_relative_to(self.path.resolve()):
                yield Path(os.path.normpath(f)).relative_to(os.path.normpath(self.path)).as_posix(), f.read_text(encoding="utf-8", errors="replace")


def as_folder(folder):
    return folder if folder is None or hasattr(folder, "find") else Folder(folder)


def _expand(directives, folder, gaps, depth=0):
    """Replace include lines with the files they name."""
    out = []
    for d in directives:
        if d.name == "include" and d.args:
            pattern = d.args[0]
            files = list(folder.find(pattern)) if folder and depth < 16 else []
            if not files and not pattern.endswith("mime.types"):
                gaps.append(f"{d.file}:{d.line}: include {pattern} was not followed")
            for shown, text in files:
                out += _expand(_parse(_tokens(text), shown, gaps), folder, gaps, depth + 1)
        else:
            if d.block is not None:
                d.block = _expand(d.block, folder, gaps, depth)
            out.append(d)
    return out


def _listen(args):
    text = args[0]
    host, _, port = text.rpartition(":") if ":" in text and not text.endswith("]") else ("", "", text)
    if text.startswith("unix:"):
        return None
    if not port.isdigit():
        host, port = port, "80"
    return (host or "*", int(port), "ssl" in args[1:])


def _targets(block, upstreams, gaps):
    for d in block:
        if d.name == "proxy_pass" and d.args:
            m = re.match(r"(https?)://([^/:$]+|\[[^\]]+\])(?::(\d+))?(?:/|$)", d.args[0])
            if not m:
                gaps.append(f"{d.file}:{d.line}: proxy_pass {d.args[0]} is decided at run time")
            elif m[2] in upstreams:
                yield from upstreams[m[2]]
            else:
                yield m[2], int(m[3] or (443 if m[1] == "https" else 80))
        if d.block:
            yield from _targets(d.block, upstreams, gaps)


def _tls_settings(block, inherited):
    """nginx takes a setting from the outer level unless this level sets it."""
    settings = dict(inherited)
    for d in block:
        if d.name in ("ssl_ecdh_curve", "ssl_protocols", "ssl_ciphers"):
            settings[d.name] = d
    return settings


def _server(d, inherited, upstreams, gaps):
    s, settings = ServerBlock(d.file, d.line), _tls_settings(d.block, inherited)
    for x in d.block:
        if x.name == "listen" and x.args:
            listen = _listen(x.args)
            s.listens += [listen] if listen else []
            s.default_for += [listen[:2]] if listen and {"default_server", "default"} & set(x.args[1:]) else []
        elif x.name == "server_name":
            s.names += x.args
        elif x.name == "ssl_certificate" and x.args:
            s.certificates.append(x.args[0])
    s.targets = list(dict.fromkeys(_targets(d.block, upstreams, gaps)))
    if not any(tls for _, _, tls in s.listens):
        return s
    if "ssl_protocols" in settings:
        p = settings["ssl_protocols"]
        s.protocols, s.protocols_at = list(p.args), f"{p.file}:{p.line}"
    symbol = s.names[0] if s.names else f"server:{s.listens[0][1]}"
    if "ssl_ciphers" in settings:
        c = settings["ssl_ciphers"]
        named = [group_identity(g) for g in parse_group_list("".join(c.args))]
        s.misplaced = [Finding("config", "misplaced", i, c.file, c.line, symbol) for i in named if i.resolved]
        if s.misplaced:
            names = ", ".join(f.identity.name.removesuffix(" key-exchange") for f in s.misplaced)
            gaps.append(f"{c.file}:{c.line}: ssl_ciphers lists {names}. OpenSSL ignores key-exchange groups there; "
                        "they belong in ssl_ecdh_curve")
    curve = settings.get("ssl_ecdh_curve")
    if curve is None or curve.args == ["auto"]:
        gaps.append(f"{s.where}: ssl_ecdh_curve is not set, so the groups depend on the OpenSSL version")
    else:
        s.groups = [Finding("config", "configured", group_identity(g), curve.file, curve.line, symbol)
                    for g in parse_group_list("".join(curve.args))]
    return s


def scan_config(text, file, folder=None):
    result = ConfigResult()
    top = _expand(_parse(_tokens(text), file, result.gaps), as_folder(folder), result.gaps)
    for http in [d for d in top if d.name == "http" and d.block is not None] or [_Directive("http", [], file, 1, top)]:
        upstreams = {}
        for d in http.block:
            if d.name == "upstream" and d.block:
                members = [x.args[0].rpartition(":") for x in d.block if x.name == "server" and x.args]
                upstreams[d.args[0]] = [(h, int(p)) for h, _, p in members if p.isdigit()]
        settings = _tls_settings(http.block, {})
        result.servers += [_server(d, settings, upstreams, result.gaps)
                           for d in http.block if d.name == "server" and d.block is not None]
    return result
