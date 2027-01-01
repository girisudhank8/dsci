"""The check that GitHub runs: python -m lab.ci OLD NEW

OLD and NEW are two versions of a deployment folder, such as lab/shop. Each one is started on real nginx and scanned,
and the recorded clients connect to it. Exit code 1 means that the new version cuts a client off, brings a new
contradiction, or does not start at all.
"""
import contextlib
import io
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from cbomviews.__main__ import main as cbomviews
from lab.real_nginx import IMAGE, START, Nginx
from lab.tls_server import make_certificate


class Refused(Exception):
    """This version could not be started or scanned."""


class _Local:
    """nginx that is installed here."""
    def __init__(self, folder):
        (folder / "logs").mkdir()
        file = folder / "run.conf"
        file.write_text((folder / "nginx.conf").read_text(encoding="utf-8") + "\nevents {}\n", encoding="utf-8")
        words = ["nginx", "-p", str(folder), "-c", str(file), "-g", f"daemon off; error_log stderr; pid {folder}/nginx.pid;"]
        tried = subprocess.run([*words, "-t"], capture_output=True, text=True)
        if tried.returncode:
            raise Refused(_reason(tried.stderr))
        self.process = subprocess.Popen(words, stderr=subprocess.DEVNULL)
        time.sleep(1)

    def stop(self):
        self.process.terminate()
        self.process.wait()


def _reason(text):
    found = re.findall(r"\[emerg\] (?:\d+#\d+: )?(.+)", text)
    return f"nginx does not accept this file: {found[0] if found else text[-300:]}"


def start_nginx(folder):
    if shutil.which("nginx"):
        return _Local(folder)
    tried = subprocess.run(["docker", "run", "--rm", "-v", f"{folder}:/lab:ro", "--entrypoint", "sh", IMAGE, "-c",
                            START.format("nginx.conf").replace("-g 'daemon off;'", "-t")], capture_output=True, text=True)
    if tried.returncode:
        raise Refused(_reason(tried.stderr))
    server = Nginx(folder, "nginx.conf")
    server.wait()
    return server


def scan(version, work):
    """Scan a copy, so that certificates and results never land in the deployment folder."""
    folder = work / "shop"
    shutil.copytree(version, folder)
    shutil.copytree(version.parent / "clients", work / "clients")
    (folder / "certs").mkdir()
    for name in set(re.findall(r"certs/([\w-]+)\.pem", (folder / "nginx.conf").read_text(encoding="utf-8"))):
        make_certificate(folder / "certs", name, "rsa:2048")
    server = start_nginx(folder)
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            code = cbomviews(["scan", str(folder / "estate.toml"), "--out", str(work / "out")])
    finally:
        server.stop()
    if code:
        raise Refused(f"the scan of {version} failed, see the error above")
    return str(work / "out" / "scan.json")


def _notes(text):
    """GitHub turns lines in this form into messages on the page."""
    kinds = {"LOCKED OUT: ": "error title=Client cut off", "opened: ": "error title=New contradiction", "nginx does not accept": "error title=nginx refuses the file",
             "the scan of": "error title=Scan failed", "Post-quantum connections": "notice title=Result", "This is the first": "notice title=Result"}
    return "\n".join(f"::{kind}::{line.removeprefix(start) if start.endswith(': ') else line}"
                     for line in text.splitlines() for start, kind in kinds.items() if line.startswith(start))


def main(arguments):
    old, new = map(Path, arguments)
    out = io.StringIO()
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as work, contextlib.redirect_stdout(out):
        code = 0
        try:
            after = scan(new, Path(work) / "new")
            if (old / "estate.toml").exists():
                code = cbomviews(["diff", scan(old, Path(work) / "old"), after, "--fail-on-new"])
            else:
                print("This is the first version, so there is nothing to compare it with.")
        except Refused as error:
            code = 1
            print(error)
    title = "This change is not safe" if code else "No client is cut off"
    text = f"{title}\n\n{out.getvalue().strip()}\n"
    print(text)
    if os.environ.get("GITHUB_ACTIONS"):        # shown on the run's page, also to visitors who are not signed in
        print(_notes(out.getvalue()))
    if summary := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(summary, "a", encoding="utf-8") as file:
            file.write(f"## {text.replace(chr(10), chr(10) + chr(10), 1)}")
    return code


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    sys.exit(main(sys.argv[1:]))
