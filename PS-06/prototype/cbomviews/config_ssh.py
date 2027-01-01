"""Read sshd_config, with the line each setting came from. Host key files are never opened."""
import shlex
from pathlib import Path

from .config_nginx import ConfigResult, ServerBlock
from .identity import ssh_identities
from .model import Finding

LISTS = {"kexalgorithms": "key-exchange", "ciphers": "cipher", "macs": "mac", "hostkeyalgorithms": "signature"}


def _lines(text, file, folder, gaps, depth=0):
    """(keyword, value, file, line) up to the first Match block, which only changes settings for some users."""
    for n, line in enumerate(text.splitlines(), 1):
        try:
            words = shlex.split(line.replace("=", " ", 1) if "=" in line.split("#")[0] else line, comments=True)
        except ValueError:
            gaps.append(f"{file}:{n}: this line could not be read")
            continue
        if not words:
            continue
        key, values = words[0].lower(), words[1:]
        if key == "match":
            gaps.append(f"{file}:{n}: Match blocks were not read")
            return
        if key != "include":
            yield key, values, file, n
            continue
        for pattern in values:
            files = sorted(Path(folder).glob(pattern)) if folder and depth < 16 and not Path(pattern).is_absolute() and pattern[0] != "/" else []
            if not files:
                gaps.append(f"{file}:{n}: Include {pattern} was not followed")
            for f in files:
                yield from _lines(f.read_text(encoding="utf-8", errors="replace"), f.relative_to(folder).as_posix(), folder, gaps, depth + 1)


def _address(text):
    """"host", "host:port" or "[v6]:port" -> (host, port or None)."""
    if text.startswith("["):
        host, _, port = text[1:].partition("]")
        return host, port.lstrip(":")
    return text.split(":") if text.count(":") == 1 else (text, "")


def scan_sshd_config(text, file, folder=None):
    result = ConfigResult()
    block = ServerBlock(file, 1, protocol="SSH", protocols=[], protocols_at="")
    ports, addresses, seen = [], [], set()
    for key, values, where, line in _lines(text, file, folder, result.gaps):
        value = "".join(values)
        if key == "port" and value.isdigit():
            ports.append(int(value))
        elif key == "listenaddress" and values:
            addresses.append(_address(values[0]))
        elif key in LISTS and key not in seen:       # sshd uses the first value it meets
            seen.add(key)
            if value[:1] in ("+", "-", "^"):
                result.gaps.append(f"{where}:{line}: {key} changes the default list, which depends on the OpenSSH version")
                continue
            names = [n for n in value.split(",") if n]
            found = list(dict.fromkeys(Finding("config", "configured", i, where, line, "sshd") for n in names for i in ssh_identities(n, LISTS[key])))
            if key == "kexalgorithms":
                block.groups, block.names_in_order = [f for f in found if f.identity.function == "key-exchange"], names
                found = [f for f in found if f not in block.groups]
            block.also += found
    if "kexalgorithms" not in seen:
        result.gaps.append(f"{file}: KexAlgorithms is not set, so the key exchange depends on the OpenSSH version")
    block.listens = [(h, int(p), True) for h, p in addresses if p] + \
                    [(h, p, True) for h in [h for h, p in addresses if not p] or ["*"] * (not addresses) for p in ports or [22]]
    result.servers.append(block)
    return result
