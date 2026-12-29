"""Local TLS servers for the lab. They listen on 127.0.0.1 only."""
import os
import re
import shutil
import socket
import subprocess
import time
from pathlib import Path


def find_openssl():
    """OpenSSL 3.5 or later is needed for ML-KEM. Git for Windows ships one."""
    for path in (os.environ.get("OPENSSL"), shutil.which("openssl"), r"C:\Program Files\Git\mingw64\bin\openssl.exe"):
        if path and Path(path).exists():
            out = subprocess.run([path, "version"], capture_output=True, text=True).stdout
            found = re.match(r"OpenSSL (\d+)\.(\d+)", out)
            if found and (int(found[1]), int(found[2])) >= (3, 5):
                return path
    return None


def make_certificate(folder, name, newkey, days=365):
    """Self-signed throwaway certificate. `newkey` is for example rsa:2048."""
    cert, key = Path(folder) / f"{name}.pem", Path(folder) / f"{name}.key"
    subprocess.run([find_openssl(), "req", "-x509", "-newkey", newkey, "-nodes", "-keyout", str(key), "-out", str(cert),
                    "-days", str(days), "-subj", f"/CN={name}"],
                   check=True, capture_output=True, env={**os.environ, "MSYS_NO_PATHCONV": "1"})
    return cert, key


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class LabServer:
    def __init__(self, certificate, groups, protocols=("TLSv1.3",), port=None, prefer=False):
        self.certificate, self.groups, self.protocols, self.prefer = certificate, groups, protocols, prefer
        self.port, self.process = port or free_port(), None

    def start(self):
        cert, key = self.certificate
        only = {("TLSv1.3",): ["-tls1_3"], ("TLSv1.2",): ["-tls1_2"]}.get(tuple(self.protocols), ["-no_tls1", "-no_tls1_1"])
        only = only + ["-serverpref"] * self.prefer         # the server's order wins, not the client's
        self.process = subprocess.Popen(
            [find_openssl(), "s_server", "-accept", f"127.0.0.1:{self.port}", "-cert", str(cert), "-key", str(key),
             "-groups", self.groups, "-www", *only],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(100):
            if self.process.poll() is not None:
                raise RuntimeError(f"lab server for {self.groups} stopped at once")
            try:
                socket.create_connection(("127.0.0.1", self.port), 0.2).close()
                return self
            except OSError:
                time.sleep(0.05)
        self.stop()
        raise RuntimeError("lab server did not start")

    def stop(self):
        if self.process and self.process.poll() is None:
            self.process.kill()
            self.process.wait()
