import json
import subprocess
import threading

import pytest
from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonStrictValidator

from cbomviews.__main__ import main
from cbomviews.clients import Outcome, load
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
        assert 0 < c["evidence"]["identity"][0]["confidence"] <= 1
    kinds = {c["cryptoProperties"]["assetType"] for c in bom["components"]}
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
