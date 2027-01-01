"""Keystores for the lab. No real private key is ever put into the JKS one."""
import os
import struct
import subprocess

from lab.tls_server import find_openssl

PASSWORD_ENV = "LAB_STORE_PASSWORD"


def write_jks(path, entries, magic=0xFEEDFEED):
    """Written by hand after the format in the JDK source, with rubbish where the locked private key would be.
    `entries` holds (kind, alias, certificate in DER or None); kind 1 is a private key, 2 a trusted certificate, 3 a secret key."""
    out = struct.pack(">III", magic, 2, len(entries))
    text = lambda s: struct.pack(">H", len(s)) + s.encode()
    for kind, alias, der in entries:
        out += struct.pack(">I", kind) + text(alias) + struct.pack(">Q", 0)
        if kind == 1:
            out += struct.pack(">I", 11) + b"SECRETBYTES" + struct.pack(">I", 1)
        out += text("X.509") + struct.pack(">I", len(der)) + der if der else b"??"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(out + b"d" * 20)
    return path


def write_pkcs12(path, certificate, name):
    """Lock a lab certificate and its throwaway key with OpenSSL, the way an administrator would."""
    path.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run([find_openssl(), "pkcs12", "-export", "-in", str(certificate[0]), "-inkey", str(certificate[1]), "-name", name,
                    "-out", str(path), "-passout", f"env:{PASSWORD_ENV}"], check=True, capture_output=True, env=os.environ)
    return path
