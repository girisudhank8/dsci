import pytest

from cbomviews.graph import build, reach
from cbomviews.source import libraries_in


def scan(**more):
    route = {"endpoint": "127.0.0.1:443", "protocol": "TLS", "sni": "a.lab", "service": "pay", "config": "images/p.tar!/nginx.conf:3", "library": "OpenSSL 3.0.17",
             "governed_by": None, "certificates": ["ff" * 32], "config_allows": ["ECDH-X25519 key-exchange"], "accepts": ["ECDH-X25519 key-exchange"]}
    asset = lambda name, old, pq, *seen: {"name": name, "resolved": True, "broken": name.startswith("MD5"), "quantum_vulnerable": old, "post_quantum": pq, "occurrences": [
        {"service": s, "view": v, "file": f, "line": 1, "symbol": ""} for s, v, f in seen]}
    return {
        "services": [{"name": "pay", "data_class": "card data"}, {"name": "hr", "data_class": "card data"}, {"name": "(unmatched) 127.0.0.1:9", "data_class": None}],
        "routes": [route, {**route, "endpoint": "127.0.0.1:9", "service": None, "config": None, "library": None, "certificates": []}],
        "assets": [asset("MD5 hash", False, False, ("pay", "code", "pay/a.py"), ("hr", "binary", "hr/tool")), asset("RSA-2048 key", True, False, ("pay", "certificate", "a.pem")),
                   asset("ECDH-X25519 key-exchange", True, False, ("pay", "endpoint", "127.0.0.1:443"))],
        "certificates": [{"fingerprint": "ff" * 32, "subject": "CN=a.lab", "key": "RSA-2048 key", "not_after": "2027-06-01T00:00:00+00:00"}],
        "keystores": [{"file": "k.p12", "service": "hr", "protection": [], "entries": [{"fingerprint": "ff" * 32}, {"fingerprint": None}]}],
        "programs": [{"file": "hr/tool", "service": "hr", "assets": ["MD5 hash"], "libraries": [{"name": "OpenSSL", "version": "1.1", "post_quantum": False}]}],
        "images": [{"file": "images/p.tar", "service": None, "tags": ["reg/p:1"], "certificates": [], "libraries": [
            {"name": "OpenSSL", "version": "3.0.17", "post_quantum": False}, {"name": "Nettle", "version": "3.8", "post_quantum": None}]}],
        "source_libraries": [{"service": "pay", "name": "PyCryptodome", "file": "pay/a.py", "line": 1}], **more}


def named(graph, ids):
    return {n["name"] for n in graph["nodes"] if n["id"] in ids}


def find(graph, name):
    return next(n for n in graph["nodes"] if n["name"] == name)


def test_every_edge_joins_two_known_nodes_once():
    g = build(scan())
    ids = [n["id"] for n in g["nodes"]]
    assert len(ids) == len(set(ids)) and all(e["from"] in ids and e["to"] in ids for e in g["edges"])
    assert len({(e["from"], e["to"]) for e in g["edges"]}) == len(g["edges"])
    assert not any("unmatched" in n["name"] for n in g["nodes"])


@pytest.mark.parametrize("name,services", [
    ("OpenSSL 3.0.17", {"pay"}), ("Nettle 3.8", {"pay"}), ("OpenSSL 1.1", {"hr"}), ("PyCryptodome", {"pay"}), ("MD5 hash", {"pay", "hr"}),
    ("CN=a.lab", {"pay", "hr"}), ("card data", {"pay", "hr"}), ("127.0.0.1:443", {"pay"}), ("127.0.0.1:9", set()), ("RSA-2048 key", {"pay", "hr"})])
def test_which_services_depend_on_it(name, services):
    g = build(scan())
    assert {n["name"] for n in g["nodes"] if n["id"] in reach(g, find(g, name)["id"]) and n["kind"] == "service"} == services


def test_what_one_service_reaches():
    g = build(scan())
    assert named(g, reach(g, find(g, "hr")["id"])) == {"hr", "card data", "hr/tool", "OpenSSL 1.1", "MD5 hash", "k.p12", "CN=a.lab", "RSA-2048 key"}


def test_a_neighbour_of_a_neighbour_is_not_reached():
    """hr and pay share MD5, but pay does not depend on hr."""
    g = build(scan())
    assert "hr" not in named(g, reach(g, find(g, "pay")["id"]))


def test_how_each_node_looks():
    g = build(scan())
    assert [find(g, n)["state"] for n in ("MD5 hash", "RSA-2048 key", "OpenSSL 1.1", "Nettle 3.8", "pay")] == ["broken", "old", "old", "", ""]
    assert find(g, "OpenSSL 1.1")["detail"] == "no ML-KEM" and find(g, "reg/p:1")["kind"] == "image"


def test_the_site_that_decides_is_linked_too():
    s = scan()
    s["routes"][0] |= {"config": "nginx.conf:20", "governed_by": "nginx.conf:3", "library": None}
    g = build(s)
    assert {"from": find(g, "nginx.conf:3")["id"], "to": "endpoint:127.0.0.1:443", "why": "decides the group list for"} in g["edges"]


@pytest.mark.parametrize("suffix,text,wanted", [
    (".py", "import hashlib, os\nfrom cryptography.hazmat.primitives import hashes\nimport Cryptodome.Hash\n'''\nimport nacl\n'''\n",
     [("Python standard library", 1), ("cryptography (Python)", 2), ("PyCryptodome", 3)]),
    (".py", "from . import ssl\nfrom .jwt import x\nimport rsautil, cryptography_vectors\n", []), (".py", "def (", []),
    (".java", "/*\nimport io.jsonwebtoken.Jwts;\n*/\nimport javax.crypto.Cipher;\nimport java.security.*;\nimport static org.bouncycastle.a.B.c;\n// import io.jsonwebtoken.Jwts;\nimport java.util.List;",
     [("Java standard library", 4), ("Bouncy Castle", 6)]),
    (".go", 'package a\nimport (\n\t"crypto/md5"\n\tx "golang.org/x/crypto/ssh"\n\t// "github.com/cloudflare/circl/kem"\n\t"fmt"\n)\nvar s = "crypto/x"', [("Go standard library", 3), ("golang.org/x/crypto", 4)])])
def test_libraries_named_by_source_code(suffix, text, wanted):
    assert libraries_in(text, suffix) == wanted


def edges(graph):
    names = {n["id"]: n["name"] for n in graph["nodes"]}
    return {(names[e["from"]], e["why"], names[e["to"]]) for e in graph["edges"]}


def test_the_reason_on_each_edge():
    s = scan()
    s["keystores"][0]["protection"] = ["AES-256 CBC cipher"]
    s["routes"][0] |= {"config": None}
    found = edges(build(s))
    assert {("pay", "listens on", "127.0.0.1:443"), ("k.p12", "is locked with", "AES-256 CBC cipher"), ("pay", "uses in its code", "MD5 hash")} <= found
    assert ("hr", "uses in its code", "MD5 hash") not in found
    assert {("reg/p:1", "contains", "images/p.tar!/nginx.conf:3"), ("pay", "is served by", "reg/p:1")} <= edges(build(scan()))
