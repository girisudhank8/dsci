"""Check our rules about nginx on real nginx: python -m lab.real_nginx

Real nginx (Docker image nginx:1.30) gets the lab's nginx.conf and lab/nginx-cases.conf. For every site, the tool
says from the file alone what the server will accept. Then it asks the server. After that the tool's own plan is
written into nginx.conf, and nginx has to start with it and serve every client that could connect before.
"""
import contextlib
import io
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from cbomviews.__main__ import main
from cbomviews.config_nginx import scan_config
from lab.run import LAB, check_rehearsal, follow_plan
from lab.tls_server import find_openssl, make_certificate

IMAGE, WORK = "nginx:1.30", LAB / "out-real"
START = "cp -r /lab /tmp/lab && cd /tmp/lab && sed -i \"s/listen 127.0.0.1:/listen $(hostname -i):/\" {0} && echo 'events {{}}' >> {0} && exec nginx -c /tmp/lab/{0} -g 'daemon off;'"
OPENSSL_35 = {"X25519MLKEM768", "ECDH-X25519"}         # what OpenSSL 3.5 offers by itself, at least


class Nginx:
    """nginx in a container. Port numbers stay the same, so the tool can use the file unchanged."""
    def __init__(self, folder, conf):
        self.name = f"cbomviews-lab-{os.getpid()}-{conf.partition('.')[0]}"
        self.ports = sorted(set(map(int, re.findall(r"listen [^;]*?:?(\d{5})\b", (folder / conf).read_text(encoding="utf-8")))))
        publish = [x for p in self.ports for x in ("-p", f"127.0.0.1:{p}:{p}")]
        subprocess.run(["docker", "run", "-d", "--rm", "--name", self.name, *publish, "-v", f"{folder}:/lab:ro", "--entrypoint", "sh", IMAGE,
                        "-c", START.format(conf)], check=True, capture_output=True)

    def wait(self):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
        for _ in range(60):
            try:
                with socket.create_connection(("127.0.0.1", self.ports[0]), 2) as s, context.wrap_socket(s):
                    return
            except ssl.SSLError as error:
                if "ALERT" in str(error).upper():       # it answered, it only has no group in common with Python
                    return
            except OSError:
                pass
            time.sleep(.25)
        log = subprocess.run(["docker", "logs", self.name], capture_output=True, text=True)
        raise RuntimeError(f"nginx did not start: {(log.stdout + log.stderr)[-500:]}")

    def stop(self):
        subprocess.run(["docker", "rm", "-f", self.name], capture_output=True)


def without_the_rest(text):
    """The lab estate without the services that do not stand behind nginx.conf."""
    text = re.sub(r"(?ms)^\[addresses\]\n.*?\n\n", "", text)
    return "\n".join(x for x in text.splitlines() if not re.match(r'(?:ssh_configs|infrastructure|images|keystores|keystore_password_env) =|  "ssh://|  "127\.0\.0\.1:1845[4-9]"', x)) + "\n"


def compare(scan, folder, files):
    """One line per site: what the file means according to the tool, and what nginx really accepts."""
    blocks = {s.where: s for f in files for s in scan_config((folder / f).read_text(encoding="utf-8"), f).servers}
    problems, right = [], 0
    for r in scan["routes"]:
        block = blocks[r["config"]]
        short = lambda names: {n.removesuffix(" key-exchange") for n in names if "key-transport" not in n and not n.startswith("DH")}
        said, got = None if r["config_allows"] is None else short(r["config_allows"]), short(r["accepts"])
        old = any("key-transport" in n for n in r["accepts"])        # only possible with TLS 1.2, and nginx allows it there by default
        good = (got >= OPENSSL_35 if said is None else got == said) and old == ("TLSv1.2" in block.protocols)
        right += good
        if not good:
            problems.append(f"{r['endpoint']} {r['sni']}: the file means {said} with {block.protocols}, nginx accepts {r['accepts']}")
    print(f"REAL NGINX: {right} of {len(scan['routes'])} sites accept exactly what the tool read from the file")
    return problems


def run():
    if not shutil.which("docker") or subprocess.run(["docker", "image", "inspect", IMAGE], capture_output=True).returncode:
        sys.exit(f"This needs a running Docker with the image {IMAGE}: docker pull {IMAGE}")
    if not find_openssl():
        sys.exit("This needs OpenSSL 3.5 or later. Set OPENSSL to its path.")
    if WORK.exists():
        shutil.rmtree(WORK)
    for name in ("apps", "clients"):
        shutil.copytree(LAB / name, WORK / name)
    for name in ("nginx.conf", "nginx-cases.conf"):
        shutil.copy(LAB / name, WORK / name)
    (WORK / "estate.toml").write_text(without_the_rest((LAB / "estate.toml").read_text(encoding="utf-8")), encoding="utf-8")
    (WORK / "certs").mkdir()
    names = sorted(set(re.findall(r"certs/([\w-]+)\.pem", "".join((WORK / f).read_text(encoding="utf-8") for f in ("nginx.conf", "nginx-cases.conf")))))
    with ThreadPoolExecutor(4) as pool:
        list(pool.map(lambda n: make_certificate(WORK / "certs", n, "rsa:2048"), names))
    servers, problems = [], []
    try:
        servers += [Nginx(WORK, "nginx.conf"), Nginx(WORK, "nginx-cases.conf")]
        for s in servers:
            s.wait()

        def scan(estate, name):
            with contextlib.redirect_stdout(io.StringIO()):
                main(["scan", str(estate), "--out", str(WORK / name)])
            return json.loads((WORK / name / "scan.json").read_text(encoding="utf-8"))

        endpoints = ", ".join(f'"127.0.0.1:{p}"' for p in servers[1].ports)
        (WORK / "cases.toml").write_text(f'configs = ["nginx-cases.conf"]\nendpoints = [{endpoints}]\n', encoding="utf-8")
        estate = WORK / "estate.toml"
        problems += compare(scan(WORK / "cases.toml", "cases"), WORK, ["nginx-cases.conf"])
        before = scan(estate, "before")
        problems += compare(before, WORK, ["nginx.conf"])

        follow_plan(WORK, before["steps"])
        servers.pop(0).stop()
        servers.append(Nginx(WORK, "nginx.conf"))
        servers[-1].wait()
        after = scan(estate, "after")
        problems += compare(after, WORK, ["nginx.conf"])
        code = main(["diff", str(WORK / "before" / "scan.json"), str(WORK / "after" / "scan.json"), "--fail-on-new"])
        problems += check_rehearsal(before, after, code)
    finally:
        for s in servers:
            s.stop()
        shutil.rmtree(WORK / "certs", ignore_errors=True)      # throwaway keys
    print("\n" + ("\n".join(problems) if problems else "Real nginx behaves as the tool says, and the plan locked nobody out."))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(run())
