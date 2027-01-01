"""Real OpenSSH servers for the lab. They listen on 127.0.0.1 only.

They need OpenSSH 9.9 or later for ML-KEM. Windows has an older one, so there we use the one
inside WSL. The host keys are made in a temporary folder there and deleted when the server stops.
"""
import functools
import os
import re
import shutil
import socket
import subprocess
import time
from pathlib import Path

from lab.tls_server import free_port

WINDOWS = os.name == "nt"
SCRIPT = """umask 077
d=$(mktemp -d) || exit 1
trap 'kill $p 2>/dev/null; rm -rf "$d"' EXIT
[ "$(id -u)" = 0 ] && mkdir -p /run/sshd
ssh-keygen -q -t ed25519 -N '' -f "$d/key"
printf 'Port %s\\nListenAddress 127.0.0.1\\nHostKey %s\\nPidFile none\\nPerSourcePenalties no\\nKexAlgorithms %s\\n' PORT "$d/key" GROUPS > "$d/conf"
/usr/sbin/sshd -D -e -f "$d/conf" 2>/dev/null & p=$!
cat > /dev/null
"""


def _output(command, encoding="utf-8"):
    try:
        done = subprocess.run(command, stdin=subprocess.DEVNULL, capture_output=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return (done.stdout + done.stderr).decode(encoding, "replace")


@functools.lru_cache
def find_sshd():
    """The words to put before a shell command so that it runs beside a new enough sshd, or None."""
    places = [()]
    if WINDOWS:
        names = _output(["wsl.exe", "-l", "-q"], "utf-16-le").split()
        places = [("wsl.exe", "-d", n, "--") for n in names if not n.startswith("docker-")]
    for place in places:
        found = re.search(r"OpenSSH_(\d+)\.(\d+)", _output([*place, "/usr/sbin/sshd", "-V"]))
        if found and (int(found[1]), int(found[2])) >= (9, 9):
            return place
    return None


def find_clients():
    """Real SSH clients on this computer: {name with version: path}."""
    places = [shutil.which("ssh")]
    if WINDOWS:
        places += [r"C:\Program Files\Git\usr\bin\ssh.exe", os.path.join(os.environ["SystemRoot"], r"System32\OpenSSH\ssh.exe")]
    found = {}
    for path in places:
        version = re.search(r"OpenSSH_(for_Windows_)?(\d+\.\d+)", _output([path, "-V"])) if path and Path(path).exists() else None
        if version:
            found.setdefault(f"{'windows-' if version[1] else ''}openssh-{version[2]}", path)
    return found


def connect(path, port, *options):
    """Start a real client. It never logs in: no password, no keys."""
    return [path, "-v", "-F", "none", "-p", str(port), "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no", "-o", "IdentitiesOnly=yes",
            "-o", "IdentityFile=none", "-o", "ConnectTimeout=8", "-o", f"UserKnownHostsFile={'NUL' if 'System32' in path else '/dev/null'}",
            *options, "lab@127.0.0.1", "true"]


def really_gets(path, port, *options):
    """The key exchange a real client ends up with, in its own words, or None if it is refused."""
    found = re.search(r"kex: algorithm: (\S+)", _output(connect(path, port, *options)))
    return None if not found or found[1] == "(no" else found[1]


class SshServer:
    def __init__(self, groups, port=None):
        self.groups, self.port, self.process = groups, port or free_port(), None

    def start(self):
        script = SCRIPT.replace("PORT", str(self.port)).replace("GROUPS", self.groups)
        self.process = subprocess.Popen([*find_sshd(), "sh", "-s"], stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.process.stdin.write(script.encode())
        self.process.stdin.flush()
        for _ in range(200):
            try:
                with socket.create_connection(("127.0.0.1", self.port), 0.5) as s:
                    s.settimeout(0.5)
                    if s.recv(4) == b"SSH-":
                        return self
            except OSError:
                pass
            if self.process.poll() is not None:
                break
            time.sleep(0.05)
        self.stop()
        raise RuntimeError(f"ssh lab server for {self.groups} did not start")

    def stop(self):
        """Closing its input ends the script, which stops sshd and deletes the key."""
        if self.process and self.process.poll() is None:
            self.process.stdin.close()
            try:
                self.process.wait(10)
            except subprocess.TimeoutExpired:
                self.process.kill()
