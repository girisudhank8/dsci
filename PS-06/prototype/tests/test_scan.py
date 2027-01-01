import json
import subprocess
import threading

import pytest
from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonStrictValidator

import test_keystore as made
from cbomviews.__main__ import main
from cbomviews.clients import Outcome, load
from cbomviews.export import to_cyclonedx
from cbomviews.scan import EstateError, run_scan
from lab.tls_server import find_openssl, free_port, make_certificate


@pytest.fixture
def estate(tmp_path, certificate, serve):
    """One service whose configuration, code and endpoint can be set per test."""
    def build(live, configured, code_groups="X25519MLKEM768:X25519", port=None):
        port = port or serve(live)
        (tmp_path / "app").mkdir(exist_ok=True)
        (tmp_path / "app" / "main.py").write_text(
            "import ssl, hashlib\nfrom http.server import HTTPServer\n"
            "ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)\n"
            f"ctx.set_groups('{code_groups}')\nhashlib.md5(b'x')\nHTTPServer(('127.0.0.1', 5001), None)\n")
        (tmp_path / "cert.pem").write_bytes(certificate[0].read_bytes())
        (tmp_path / "nginx.conf").write_text(
            f"http {{ server {{ listen {port} ssl; server_name a.lab; ssl_protocols TLSv1.3;\n ssl_certificate cert.pem;\n"
            f" ssl_ecdh_curve {configured};\n location / {{ proxy_pass http://127.0.0.1:5001; }} }} }}\n")
        (tmp_path / "estate.toml").write_text(
            f'configs = ["nginx.conf"]\nendpoints = ["127.0.0.1:{port}"]\n[[services]]\nname = "pay"\nsource = "app"\n'
            'data_class = "health records"\nshelf_life_years = 25\ntrust_years = 2\ncriticality = "high"\nexposure = "internet"\n')
        return tmp_path / "estate.toml", port
    return build


def test_end_to_end_blocked_upgrade(estate):
    path, port = estate("X25519", "X25519")
    s = run_scan(path)
    assert [c["type"] for c in s["contradictions"]] == ["blocked-upgrade"]
    assert s["contradictions"][0]["service"] == "pay"
    assert {i["queue"] for i in s["items"]} == {"key-exchange", "signature", "fix-now"}
    x = next(i for i in s["items"] if i["name"].startswith("ECDH-X25519"))
    assert set(x["views"]) == {"code", "config", "endpoint"}


def test_cbom_is_schema_valid_and_carries_evidence(estate, tmp_path):
    path, port = estate("X25519MLKEM768:X25519", "X25519MLKEM768:X25519")
    assert main(["scan", str(path), "--out", str(tmp_path / "out")]) == 0
    text = (tmp_path / "out" / "cbom.json").read_text()
    assert JsonStrictValidator(SchemaVersion.V1_7).validate_str(text) is None
    bom = json.loads(text)
    assert bom["specVersion"] == "1.7"
    for c in bom["components"]:
        assert c["evidence"]["occurrences"], c["name"]
        assert c["type"] == "library" or 0 < c["evidence"]["identity"][0]["confidence"] <= 1
    kinds = {c["cryptoProperties"]["assetType"] for c in bom["components"] if "cryptoProperties" in c}
    assert {"algorithm", "certificate"} <= kinds
    refs = {c["bom-ref"] for c in bom["components"]} | {s["bom-ref"] for s in bom["services"]}
    assert all(d["ref"] in refs and set(d.get("dependsOn", [])) <= refs for d in bom["dependencies"])


def test_no_private_key_material_in_any_output(estate, certificate, tmp_path):
    path, port = estate("X25519", "X25519")
    (tmp_path / "cert.pem").write_text(certificate[1].read_text() + certificate[0].read_text())
    main(["scan", str(path), "--out", str(tmp_path / "out")])
    written = "".join(p.read_text() for p in (tmp_path / "out").iterdir())
    secret = [line for line in certificate[1].read_text().splitlines() if "-----" not in line]
    assert not any(line in written for line in secret)
    assert "private key is stored in the same file" in written


def test_fix_closes_the_contradiction_and_ci_step_passes(estate, serve, tmp_path, capsys):
    port = serve("X25519")
    path, _ = estate(None, "X25519", port=port)
    main(["scan", str(path), "--out", str(tmp_path / "bad")])
    path, _ = estate(None, "X25519", code_groups="X25519", port=port)
    main(["scan", str(path), "--out", str(tmp_path / "good")])
    good, bad = str(tmp_path / "good" / "scan.json"), str(tmp_path / "bad" / "scan.json")
    assert main(["diff", bad, good, "--fail-on-new"]) == 0
    assert "closed" in capsys.readouterr().out
    assert main(["diff", good, bad, "--fail-on-new"]) == 1


def test_address_outside_the_lab_stops_the_scan(estate):
    path, port = estate("X25519", "X25519")
    path.write_text(path.read_text().replace(f"127.0.0.1:{port}", "8.8.8.8:443"))
    with pytest.raises(EstateError, match="8.8.8.8"):
        run_scan(path)


@pytest.mark.parametrize("text,problem", [
    ("services = 3 3", "TOML"),
    ('[[services]]\nsource = "app"\n', "name"),
    ('[[services]]\nname = "a"\nsource = "missing"\n', "missing"),
    ('[[services]]\nname = "a"\nsource = "."\ncriticality = "huge"\n', "criticality"),
    ('[plan]\nquantum_yeer = 2035\n', "quantum_yeer"),
    ('[plan]\nquantum_early = "soon"\n', "quantum_early"),
    ('[plan]\nquantum_early = 2040\n', "quantum_early"),
    ('[plan]\ncritical_infrastructure = "yes"\n', "critical_infrastructure"),
    ('[[services]]\nname = "a"\nsource = "."\ncritical_infrastructure = 1\n', "critical_infrastructure"),
    ('[[services]]\nname = "a"\nsource = "."\nshelf_life_years = "7 years"\n', "shelf_life_years"),
    ('[[services]]\nname = "a"\nsource = "."\ntrust_years = -1\n', "trust_years"),
    ('[weights]\nexposure = -0.5\n', "exposure"),
    ('clients = ["missing.hello"]\n', "missing.hello"),
    ('clients = ["estate.toml"]\n', "not a recorded client"),
    ('[[services]]\nname = "a"\nsource = "."\nclients = ["java"]\n', "java"),
    ('[weights]\nexposure = "high"\n', "exposure"),
])
def test_mistakes_in_the_estate_file_are_explained(tmp_path, text, problem, capsys):
    (tmp_path / "estate.toml").write_text(text)
    assert main(["scan", str(tmp_path / "estate.toml")]) == 2
    assert problem in capsys.readouterr().err


def test_owner_supplied_port_is_used_when_code_hides_it(estate):
    path, port = estate("X25519", "X25519")
    app = path.parent / "app" / "main.py"
    app.write_text(app.read_text().replace("5001", "PORT"))
    assert run_scan(path)["routes"][0]["service"] is None
    path.write_text(path.read_text() + "port = 5001\n")
    assert run_scan(path)["routes"][0]["service"] == "pay"


def test_partly_answered_endpoint_does_not_count_as_answered():
    from cbomviews.endpoint_tls import RSA_TRANSPORT, EndpointResult
    from cbomviews.scan import status
    assert status(EndpointResult("a", refused=[RSA_TRANSPORT])) == "answered"
    assert status(EndpointResult("a", refused=[RSA_TRANSPORT], inconclusive=["X25519: timeout"])) == "partly answered"
    assert status(EndpointResult("a", inconclusive=["timeout"])) == "no answer"


def test_certificate_is_linked_to_its_endpoint_and_service(estate, tmp_path):
    path, port = estate("X25519", "X25519")
    main(["scan", str(path), "--out", str(tmp_path / "out")])
    scan = json.loads((tmp_path / "out" / "scan.json").read_text())
    fingerprint = scan["certificates"][0]["fingerprint"]
    assert scan["routes"][0]["certificates"] == [fingerprint]
    bom = json.loads((tmp_path / "out" / "cbom.json").read_text())
    service = next(d for d in bom["dependencies"] if d["ref"] == "service:pay")
    assert f"cert:{fingerprint[:16]}" in service["dependsOn"]


def test_scan_writes_a_dashboard(estate, tmp_path):
    path, port = estate("X25519", "X25519")
    main(["scan", str(path), "--out", str(tmp_path / "out")])
    assert "Blocked upgrade" in (tmp_path / "out" / "dashboard.html").read_text(encoding="utf-8")


def test_the_plan_in_the_estate_file_reaches_the_ranking(estate):
    path, port = estate("X25519", "X25519", code_groups="X25519")
    path.write_text(path.read_text() + "[plan]\nquantum_early = 2090\nquantum_late = 2095\n")
    s = run_scan(path)
    assert s["plan"] == {"quantum_early": 2090, "quantum_late": 2095, "critical_infrastructure": False}
    assert {i["tier"] for i in s["items"] if i["queue"] == "key-exchange"} == {3}


def test_one_service_can_be_critical_infrastructure_in_an_ordinary_estate(estate):
    path, port = estate("X25519", "X25519", code_groups="X25519")
    assert {i["finish_by"] for i in run_scan(path)["items"]} == {None, 2030, 2033}          # None: MD5, fix now
    path.write_text(path.read_text().replace("[[services]]\n", "[[services]]\ncritical_infrastructure = true\n", 1))
    s = run_scan(path)
    assert {i["finish_by"] for i in s["items"]} == {None, 2028, 2029}
    assert s["services"][0]["critical_infrastructure"] is True


def test_all_weights_zero_is_not_a_crash(estate):
    path, port = estate("X25519", "X25519", code_groups="X25519")
    names = ("quantum", "lifetime", "exposure", "criticality", "expiry", "agility")
    path.write_text(path.read_text() + "[weights]\n" + "".join(f"{n} = 0\n" for n in names))
    assert {i["score"] for i in run_scan(path)["items"]} == {0}


def test_every_certificate_of_a_service_counts_and_not_only_the_last_one(estate, tmp_path):
    """A long-lived certificate must not disappear behind a short-lived one with the same key type."""
    path, _ = estate("X25519", "X25519", code_groups="X25519")
    make_certificate(tmp_path, "long", "rsa:2048", days=20 * 365)
    config = (tmp_path / "nginx.conf").read_text()
    for order in ("long.pem; ssl_certificate cert.pem;", "cert.pem; ssl_certificate long.pem;"):
        (tmp_path / "nginx.conf").write_text(config.replace("cert.pem;", order))
        key, = [i for i in run_scan(path)["items"] if i["name"] == "RSA-2048 key"]
        assert key["tier"] == 1 and any("must stay valid until" in r for r in key["reasons"])


@pytest.fixture
def client(tmp_path):
    """Record a real client through the command line."""
    def build(name, *args):
        port, done = free_port(), []
        connect = [find_openssl(), "s_client", "-connect", f"127.0.0.1:{port}", *args]

        def keep_trying():
            while not done:
                subprocess.run(connect, stdin=subprocess.DEVNULL, capture_output=True, timeout=20)
        thread = threading.Thread(target=keep_trying)
        thread.start()
        try:
            code = main(["record", name, "--port", str(port), "--out", str(tmp_path), "--wait", "15"])
        finally:
            done.append(True)
            thread.join()
        assert code == 0
        return f"{name}.hello"
    return build


def with_clients(path, client, service_line=""):
    files = [client("modern"), client("old", "-groups", "X25519")]
    path.write_text(f"clients = {files}\n" + path.read_text() + service_line)
    return run_scan(path)


def test_recorded_clients_are_replayed_and_reported(estate, client):
    path, _ = estate("X25519MLKEM768:X25519", "X25519MLKEM768:X25519")
    s = with_clients(path, client)
    assert [(c["name"], c["post_quantum"]) for c in s["clients"]] == [("modern", True), ("old", False)]
    assert [(c["client"], c["result"]) for c in s["routes"][0]["clients"]] == [("modern", "post-quantum"), ("old", "classical")]
    assert s["routes"][0]["accepts"] == ["ECDH-X25519 key-exchange", "X25519MLKEM768 key-exchange"]
    assert "First update old" in next(c for c in s["contradictions"] if c["type"] == "open-fallback")["fix"]


def test_a_service_can_name_the_clients_it_really_has(estate, client):
    path, _ = estate("X25519MLKEM768:X25519", "X25519MLKEM768:X25519")
    s = with_clients(path, client, 'clients = ["modern"]\n')
    assert [c["client"] for c in s["routes"][0]["clients"]] == ["modern"]


def test_recording_nothing_is_explained(tmp_path, capsys):
    assert main(["record", "x", "--out", str(tmp_path), "--wait", "0.2"]) == 2
    assert "no client connected" in capsys.readouterr().err


def test_the_result_names_the_block_that_decides(estate, tmp_path):
    path, port = estate("X25519", "X25519MLKEM768")
    conf = tmp_path / "nginx.conf"
    conf.write_text(conf.read_text().replace("http {", f"http {{ server {{ listen {port} ssl default_server; ssl_protocols TLSv1.3; ssl_ecdh_curve X25519; }}\n"))
    s = run_scan(path)
    pay = next(r for r in s["routes"] if r["service"] == "pay")
    assert (pay["config"], pay["governed_by"]) == ("nginx.conf:2", "nginx.conf:1")
    assert (pay["config_allows"], pay["config_ignored"]) == (["ECDH-X25519 key-exchange"], ["X25519MLKEM768 key-exchange"])
    assert pay["code_asks"] == ["ECDH-X25519 key-exchange", "X25519MLKEM768 key-exchange"]
    assert "default server" in next(c for c in s["contradictions"] if c["service"] == "pay")["fix"]
    backlog = next(i for i in s["items"] if i["service"] == "pay" and i["name"].startswith("ECDH-X25519"))
    assert "nginx.conf:1" in backlog["where"] and not any(o["line"] == 3 and o["view"] == "config" for a in s["assets"] for o in a["occurrences"])


def test_the_plan_is_part_of_the_result(estate, client):
    path, port = estate("X25519", "X25519")
    s = with_clients(path, client)
    assert {x["kind"] for x in s["steps"]} == {"allow", "client", "close", "certificate", "code"}
    allow = next(x for x in s["steps"] if x["kind"] == "allow")
    assert allow["setting"] == {"where": "nginx.conf:3", "directive": "ssl_ecdh_curve", "groups": "X25519MLKEM768:X25519"} and allow["wave"] == 1


def test_an_unclear_client_means_the_endpoint_is_only_partly_answered(estate, client, monkeypatch):
    """Otherwise a client's problem could later be reported as closed without having been checked."""
    path, port = estate("X25519MLKEM768", "X25519MLKEM768")
    monkeypatch.setattr("cbomviews.scan.recorded.replay", lambda c, *a: Outcome(c, "unclear", None, "TimeoutError"))
    s = with_clients(path, client)
    assert s["endpoints"] == {f"127.0.0.1:{port}": "partly answered"}
    assert any("cannot tell what modern gets" in g for g in s["gaps"])


def test_a_recording_does_not_keep_the_site_name(client, tmp_path):
    file = tmp_path / client("someone", "-servername", "private.example")
    assert b"private.example" not in load(file).hello and load(file).offers


# --- keystores ---

@pytest.fixture
def with_store(tmp_path, monkeypatch):
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "main.py").write_text("x = 1\n")
    key = made.rsa.generate_private_key(65537, 2048)
    pair = made.make("signer", key)
    made.jks(tmp_path / "app" / "old.jks", [(1, "signer", pair[1]), (2, "ca", pair[1])])
    made.p12(tmp_path / "new.p12", pair)
    monkeypatch.setenv("LAB_STORE", made.PASSWORD.decode())

    def build(extra='keystores = ["new.p12"]\nkeystore_password_env = "LAB_STORE"'):
        (tmp_path / "estate.toml").write_text(f'[[services]]\nname = "pay"\nsource = "app"\nshelf_life_years = 5\ntrust_years = 9\n{extra}\n')
        return tmp_path / "estate.toml"
    return build


def test_keystores_are_found_in_the_source_and_named_by_the_owner(with_store):
    s = run_scan(with_store())
    assert [(k["file"], k["format"], k["service"], len(k["entries"])) for k in s["keystores"]] == [
        ("new.p12", "PKCS#12", "pay", 1), ("app/old.jks", "JKS", "pay", 2)]
    assert s["keystores"][0]["entries"][0] | {"fingerprint": 0, "not_after": 0} == {
        "alias": "ledger key", "kind": "private key", "key": "RSA-2048 key", "fingerprint": 0, "not_after": 0}
    key = next(a for a in s["assets"] if a["name"] == "RSA-2048 key")
    assert sorted(o["file"] for o in key["occurrences"] if o["view"] == "keystore") == ["app/old.jks#signer", "new.p12#ledger key"]


def test_keystore_keys_and_old_locks_reach_the_backlog_and_the_plan(with_store):
    s = run_scan(with_store())
    queues = {i["name"]: (i["queue"], i["replacement"]) for i in s["items"]}
    assert queues["RSA-2048 key"][0] == "signature"
    assert queues["SHA-1 password protection key-derivation"] == ("fix-now", "A PKCS#12 keystore locked with AES-256")
    steps = {x["key"]: x for x in s["steps"]}
    lock, key = steps["code|pay|SHA-1 password protection key-derivation"], steps["code|pay|RSA-2048 key"]
    assert "Convert the keystore" in lock["action"] and lock["where"] == ["app/old.jks"]
    assert "in 2 keystores" in key["action"] and set(key["where"]) == {"new.p12#ledger key", "app/old.jks#signer"}


def test_one_certificate_in_a_keystore_and_on_a_server_is_one_certificate(with_store, tmp_path):
    s = run_scan(with_store())
    assert [c["files"] for c in s["certificates"]] == [["new.p12#ledger key", "app/old.jks#signer", "app/old.jks#ca"]]
    bom = to_cyclonedx(s)
    store = next(c for c in bom["components"] if c["name"] == "app/old.jks")
    linked = {d["ref"]: d["dependsOn"] for d in bom["dependencies"]}
    assert store["type"] == "file" and {"name": "cbomviews:keystore-format", "value": "JKS"} in store["properties"]
    assert set(linked[store["bom-ref"]]) == {"cert:" + s["certificates"][0]["fingerprint"][:16], "crypto:sha-1-password-protection-key-derivation"}
    assert store["bom-ref"] in linked["service:pay"]


def test_a_keystore_copy_of_a_live_certificate_does_not_make_it_more_urgent(estate, certificate, tmp_path):
    path, _ = estate("X25519", "X25519")
    plain = run_scan(path)
    made.write_jks(tmp_path / "app" / "copy.jks", [(1, "tls", made.x509.load_pem_x509_certificate(certificate[0].read_bytes()).public_bytes(made.serialization.Encoding.DER))])
    s = run_scan(path)
    item = lambda scan: next(i for i in scan["items"] if i["name"] == "RSA-2048 key")
    assert item(s)["tier"] == item(plain)["tier"] and item(s)["timing"] == item(plain)["timing"]
    step = next(x for x in s["steps"] if x["key"] == "certificate|cert.pem")
    assert step["where"] == ["cert.pem", "app/copy.jks#tls"] and "code|pay|RSA-2048 key" not in {x["key"] for x in s["steps"]}


def test_keystore_password_never_reaches_an_output(with_store, tmp_path):
    main(["scan", str(with_store()), "--out", str(tmp_path / "out")])
    assert "lab only" not in "".join(p.read_text(encoding="utf-8") for p in (tmp_path / "out").iterdir())
    text = (tmp_path / "out" / "cbom.json").read_text(encoding="utf-8")
    assert JsonStrictValidator(SchemaVersion.V1_7).validate_str(text) is None


def test_keystore_mistakes_are_explained(with_store):
    with pytest.raises(EstateError, match="no.p12"):
        run_scan(with_store('keystores = ["no.p12"]'))
    s = run_scan(with_store('keystores = ["new.p12"]\nkeystore_password_env = "NOT_SET"'))
    assert any("NOT_SET" in g for g in s["gaps"]) and s["keystores"][0]["entries"][0]["key"] is None


INFRA = """
kind: ConfigMap
metadata: {name: ingress-nginx-controller}
data: {ssl-protocols: TLSv1.3, ssl-ecdh-curve: "X25519MLKEM768:X25519"}
---
kind: Ingress
metadata: {name: pay}
spec:
  tls: [{secretName: pay-tls}]
  defaultBackend: {service: {name: pay, port: {number: 80}}}
---
kind: Service
metadata: {name: pay}
spec: {ports: [{port: 80, targetPort: 5001}]}
---
kind: Secret
metadata: {name: pay-tls}
data: {tls.crt: CERT}
---
kind: Certificate
metadata: {name: other}
spec: {secretName: unrelated}
"""


@pytest.fixture
def on_kubernetes(estate, certificate, tmp_path):
    path, port = estate("X25519", "X25519")
    (tmp_path / "deploy").mkdir()
    encoded = __import__("base64").b64encode(certificate[0].read_bytes()).decode()
    (tmp_path / "deploy" / "pay.yaml").write_text(INFRA.replace("CERT", encoded))
    text = path.read_text().replace('configs = ["nginx.conf"]', 'infrastructure = ["deploy"]')
    path.write_text(text + f'[addresses]\n"Ingress/pay" = "127.0.0.1:{port}"\n')
    return path


def test_kubernetes_files_are_compared_with_the_live_endpoint(on_kubernetes):
    s = run_scan(on_kubernetes)
    (r,) = s["routes"]
    assert (r["service"], r["config"]) == ("pay", "deploy/pay.yaml:6") and r["config_allows"] == ["ECDH-X25519 key-exchange", "X25519MLKEM768 key-exchange"]
    assert [c["type"] for c in s["contradictions"]] == ["blocked-upgrade"]
    assert s["certificates"][0]["file"] == "deploy/pay.yaml:18" and r["certificates"] == [s["certificates"][0]["fingerprint"]]
    assert any(a["name"] == "RSA-2048 key" and o["service"] == "(unmatched) deploy/pay.yaml" for a in s["assets"] for o in a["occurrences"])
    assert main(["scan", str(on_kubernetes), "--out", str(on_kubernetes.parent / "out")]) == 0


def test_infrastructure_mistakes_are_explained(tmp_path, capsys):
    (tmp_path / "x.tf").write_text("")
    for text, problem in (('infrastructure = ["gone"]\n', "gone"), ('infrastructure = ["x.tf"]\n[addresses]\n"Ingress/a" = "port 5"\n', "Ingress/a")):
        (tmp_path / "estate.toml").write_text(text)
        assert main(["scan", str(tmp_path / "estate.toml")]) == 2 and problem in capsys.readouterr().err


def test_keys_named_in_infrastructure_files_belong_to_a_step(on_kubernetes, client):
    file = on_kubernetes.parent / "deploy" / "pay.yaml"
    file.write_text(file.read_text().partition("---\nkind: Secret")[0] + "---\nkind: Certificate\nmetadata: {name: pay}\nspec: {secretName: pay-tls}\n")
    (file.parent / "keys.tf").write_text('resource "aws_kms_key" "sign" {\n  customer_master_key_spec = "ECC_NIST_P256"\n}\n')
    with_clients(on_kubernetes, client)
    s = run_scan(on_kubernetes)
    assert {i["key"] for i in s["items"]} <= {k for x in s["steps"] for k in x["closes"]}
    certificate = next(x for x in s["steps"] if x["kind"] == "certificate")
    assert certificate["where"] == ["deploy/pay.yaml:16"] and "Certificate/pay" in certificate["action"]
    assert certificate["needs"] == ["issuer|the issuer of Certificate/pay"]         # the recorded client checks ML-DSA already
    key = next(x for x in s["steps"] if x["where"] == ["deploy/keys.tf:2"])
    assert key["action"].startswith("Replace the EC-P-256 key that deploy/keys.tf:2 creates")


def test_a_request_and_the_certificate_it_made_are_one_step(on_kubernetes):
    file = on_kubernetes.parent / "deploy" / "pay.yaml"
    file.write_text(file.read_text() + "---\nkind: Certificate\nmetadata: {name: pay}\nspec: {secretName: pay-tls}\n")
    s = run_scan(on_kubernetes)
    assert [x["where"] for x in s["steps"] if x["kind"] == "certificate"] == [["deploy/pay.yaml:18"]]
    assert next(i for i in s["items"] if i["service"] == "pay" and i["name"] == "RSA-2048 key")["where"][:1]


@pytest.fixture
def in_an_image(estate, certificate, tmp_path):
    from lab.images import package, write_image
    path, port = estate("X25519", "X25519")
    write_image(tmp_path / "proxy.tar", [
        ("FROM debian:12", {"var/lib/dpkg/status": package("3.0.17-1")}),
        ("COPY nginx.conf", {"etc/nginx/nginx.conf": "http { server { listen 443 ssl; ssl_protocols TLSv1.3; ssl_certificate a.pem; ssl_ecdh_curve X25519MLKEM768:X25519;"
                                                     " location / { proxy_pass http://pay:5001; } } }", "etc/nginx/a.pem": certificate[0].read_bytes()}),
        ("COPY key", {"etc/nginx/a.key": certificate[1].read_bytes()})])
    path.write_text(path.read_text().replace('configs = ["nginx.conf"]', 'images = ["proxy.tar"]') + f'[addresses]\n"proxy.tar:443" = "127.0.0.1:{port}"\n')
    return path


def test_an_image_is_compared_with_the_live_endpoint(in_an_image, tmp_path, certificate):
    assert main(["scan", str(in_an_image), "--out", str(tmp_path / "out")]) == 0
    s = json.loads((tmp_path / "out" / "scan.json").read_text())
    (r,), (c,), (i,) = s["routes"], s["contradictions"], s["images"]
    assert r["service"] == "pay" and r["config"] == "proxy.tar!/etc/nginx/nginx.conf:1" and r["library"] == "OpenSSL 3.0.17"
    assert c["type"] == "blocked-upgrade" and "OpenSSL 3.0.17" in c["fix"]
    assert i["layers"][0] == "FROM debian:12" and i["libraries"] == [{"name": "OpenSSL", "version": "3.0.17", "file": "proxy.tar!/var/lib/dpkg/status", "layer": 1, "post_quantum": False}]
    assert i["certificates"] == [{"file": "proxy.tar!/etc/nginx/a.pem", "layer": 2, "fingerprint": s["certificates"][0]["fingerprint"]}]
    assert any("private key is stored in layer 3" in g for g in s["gaps"]) and {x["kind"] for x in s["steps"]} >= {"library", "allow"}
    bom = (tmp_path / "out" / "cbom.json").read_text()
    assert JsonStrictValidator(SchemaVersion.V1_7).validate_str(bom) is None
    library = next(x for x in json.loads(bom)["components"] if x["type"] == "library" and x["name"] == "OpenSSL")
    assert library["version"] == "3.0.17" and library["evidence"]["occurrences"][0]["location"] == "proxy.tar!/var/lib/dpkg/status"
    for file in (tmp_path / "out").iterdir():
        assert certificate[1].read_text().splitlines()[2] not in file.read_text(encoding="utf-8")


def test_an_image_that_is_missing_is_explained(tmp_path, capsys):
    (tmp_path / "estate.toml").write_text('images = ["gone.tar"]\n')
    assert main(["scan", str(tmp_path / "estate.toml")]) == 2 and "gone.tar" in capsys.readouterr().err


def test_nginx_text_in_a_configmap_with_a_mounted_certificate(estate, tmp_path):
    path, port = estate("X25519", "X25519")
    (tmp_path / "c.yaml").write_text("kind: ConfigMap\nmetadata: {name: x}\ndata:\n  a.conf: |\n    server {\n      " +
                                     f"listen {port} ssl; ssl_certificate /run/a.pem; ssl_ecdh_curve X25519;\n" + "      location / { proxy_pass http://pay:5001; }\n    }\n")
    path.write_text(path.read_text().replace('configs = ["nginx.conf"]', 'infrastructure = ["c.yaml"]'))
    assert any("/run/a.pem" in g for g in run_scan(path)["gaps"])


@pytest.fixture
def with_programs(estate, tmp_path):
    from lab.binaries import write_elf, write_pe
    path, _ = estate("X25519", "X25519")
    (tmp_path / "app" / "bin").mkdir()
    (tmp_path / "app" / "bin" / "stamp").write_bytes(write_elf(["libcrypto.so.1.1"], ["EVP_md5", "RSA_sign"], bytes.fromhex("637c777bf26b6fc53001672bfed7ab76")))
    (tmp_path / "vendor.exe").write_bytes(write_pe({"libcrypto-3-x64.dll": ["EVP_rc4"]}))
    path.write_text(path.read_text(encoding="utf-8").replace('name = "pay"', 'name = "pay"\nprograms = ["vendor.exe"]', 1), encoding="utf-8")
    return path


def test_programs_are_found_in_the_source_and_named_by_the_owner(with_programs):
    s = run_scan(with_programs)
    assert [(p["file"], p["format"], p["service"]) for p in s["programs"]] == [("vendor.exe", "PE", "pay"), ("app/bin/stamp", "ELF", "pay")]
    assert s["programs"][1]["libraries"] == [{"name": "OpenSSL", "version": "1.1", "post_quantum": False}]
    assert s["programs"][1]["functions"] == ["EVP_md5", "RSA_sign"] and [h["name"] for h in s["programs"][1]["hints"]] == ["AES"]
    md5 = next(a for a in s["assets"] if a["name"] == "MD5 hash")
    assert {"service": "pay", "view": "binary", "evidence": "imported", "file": "app/bin/stamp", "line": None, "symbol": "EVP_md5"} in md5["occurrences"]
    assert not any(a["family"] == "AES" for a in s["assets"])
    assert any("app/bin/stamp" in g and "AES" in g and "not counted" in g for g in s["gaps"])


def test_programs_reach_the_backlog_and_the_plan(with_programs):
    s = run_scan(with_programs)
    item = next(i for i in s["items"] if i["name"] == "RC4 cipher")
    assert (item["queue"], item["views"], item["where"], item["missing"]) == ("fix-now", ["binary"], ["vendor.exe"], [])
    step = next(x for x in s["steps"] if x["key"] == "code|pay|RC4 cipher")
    assert "RC4" in step["action"] and "the program vendor.exe" in step["action"] and "who builds" in step["note"] and step["where"] == ["vendor.exe"]


def test_a_program_in_the_cbom(with_programs):
    bom = to_cyclonedx(run_scan(with_programs))
    assert JsonStrictValidator(SchemaVersion.V1_7).validate_str(json.dumps(bom)) is None
    program = next(c for c in bom["components"] if c["name"] == "app/bin/stamp")
    linked = {d["ref"]: d["dependsOn"] for d in bom["dependencies"]}
    assert program["type"] == "application" and {"library:openssl-1.1", "crypto:md5-hash"} <= set(linked[program["bom-ref"]])
    assert program["bom-ref"] in linked["service:pay"]
    assert next(c for c in bom["components"] if c["bom-ref"] == "library:openssl-1.1")["evidence"]["occurrences"] == [
        {"location": "app/bin/stamp", "additionalContext": "linked by this program"}]
    md5 = next(c for c in bom["components"] if c["name"] == "MD5 hash")
    assert "binary-analysis" in {m["technique"] for m in md5["evidence"]["identity"][0]["methods"]}
    assert len({d["ref"] for d in bom["dependencies"]}) == len(bom["dependencies"])


def test_a_missing_or_wrong_program_is_explained(estate, tmp_path):
    path, _ = estate("X25519", "X25519")
    text = path.read_text(encoding="utf-8")
    path.write_text(text.replace('name = "pay"', 'name = "pay"\nprograms = ["gone"]', 1), encoding="utf-8")
    with pytest.raises(EstateError, match="program gone does not exist"):
        run_scan(path)
    path.write_text(text.replace('name = "pay"', 'name = "pay"\nprograms = ["app/main.py"]', 1), encoding="utf-8")
    assert any("app/main.py" in g and "not a compiled program" in g for g in run_scan(path)["gaps"])


def test_source_libraries_and_ssh_addresses_in_the_cbom(estate):
    s = run_scan(estate("X25519", "X25519")[0])
    assert s["source_libraries"] == [{"service": "pay", "name": "Python standard library", "file": "app/main.py", "line": 1}]
    bom = to_cyclonedx(s)
    library = next(c for c in bom["components"] if c["type"] == "library")
    assert library["evidence"]["occurrences"] == [{"location": "app/main.py", "line": 1, "additionalContext": "imported by this source file"}]
    assert library["bom-ref"] in {d["ref"]: d["dependsOn"] for d in bom["dependencies"]}["service:pay"]
    s["images"] = [{"file": "p.tar", "service": None, "tags": [], "libraries": [], "certificates": []}]
    linked = lambda: {d["ref"]: d["dependsOn"] for d in to_cyclonedx(s)["dependencies"]}["service:pay"]
    assert "image:p.tar" not in linked()
    s["routes"][0]["config"] = "p.tar!/etc/nginx/nginx.conf:3"
    assert "image:p.tar" in linked()
    s["routes"][0]["protocol"] = "SSH"
    assert to_cyclonedx(s)["services"][0]["endpoints"] == [f"ssh://{s['routes'][0]['endpoint']}"]


def test_a_server_block_without_an_endpoint_is_still_in_the_inventory(estate, tmp_path):
    path, _ = estate("X25519", "X25519")
    conf = tmp_path / "nginx.conf"
    conf.write_text(conf.read_text().rstrip().removesuffix("}") + "\nserver { listen 9999 ssl; server_name b.lab; ssl_certificate cert.pem;\n ssl_ecdh_curve P-384; } }\n")
    s = run_scan(path)
    (seen,) = next(a for a in s["assets"] if a["name"] == "ECDH-P-384 key-exchange")["occurrences"]
    assert (seen["service"], seen["view"], seen["file"]) == ("(unmatched) nginx.conf:5", "config", "nginx.conf") and seen["line"] == 6
    key = next(a for a in s["assets"] if a["name"] == "RSA-2048 key")
    assert {o["service"] for o in key["occurrences"]} == {"pay", "(unmatched) nginx.conf:5"}
    assert any("no listed endpoint uses this server block" in g for g in s["gaps"])
    assert any(i["name"] == "ECDH-P-384 key-exchange" and i["missing"] for i in s["items"])
