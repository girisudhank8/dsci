import shutil
import socket
import subprocess
import struct
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from cbomviews.clients import SshClient, agree, load, record_ssh, save
from cbomviews.config_ssh import scan_sshd_config
from cbomviews.contradictions import on_route
from cbomviews.endpoint_ssh import probe
from cbomviews.endpoint_tls import NotInLab
from cbomviews.identity import group_identity, ssh_identities, ssh_name
from cbomviews.link import Route, Service, link
from cbomviews.rank import Facts, rank
from cbomviews.scan import EstateError, run_scan
from cbomviews.steps import migration_steps
from lab.ssh_server import SshServer, connect, find_clients, find_sshd, really_gets

HYBRID, X25519, SNTRUP = group_identity("X25519MLKEM768"), group_identity("X25519"), ssh_identities("sntrup761x25519-sha512")[0]
MLKEM, CURVE, NTRU = "mlkem768x25519-sha256", "curve25519-sha256", "sntrup761x25519-sha512"


def kexinit(kex, keys="ssh-ed25519", ciphers="aes256-gcm@openssh.com", macs="hmac-sha2-256"):
    lists = [kex, keys, ciphers, ciphers, macs, macs, "none", "none", "", ""]
    return b"\x14" + b"\x07" * 16 + b"".join(struct.pack("!I", len(x)) + x.encode() for x in lists) + b"\0" * 5


def packet(payload):
    pad = 8 - (len(payload) + 5) % 8 + 4
    return struct.pack("!IB", len(payload) + pad + 1, pad) + payload + b"\0" * pad


@pytest.fixture
def speak():
    """A tiny server that says exactly these bytes, after the visitor has introduced itself."""
    open_servers = []

    def start(banner, after=b""):
        server = socket.create_server(("127.0.0.1", 0))
        server.settimeout(5)
        open_servers.append(server)

        def talk():
            try:
                connection, _ = server.accept()
                with connection:
                    connection.settimeout(5)
                    connection.sendall(banner)
                    connection.recv(200)
                    connection.sendall(after)
                    connection.recv(200)
            except OSError:
                pass
        threading.Thread(target=talk, daemon=True).start()
        return server.getsockname()[1]
    yield start
    for server in open_servers:
        server.close()


def ask(speak, kex, **more):
    return probe("127.0.0.1", speak(b"SSH-2.0-test\r\n", packet(kexinit(kex, **more))))


# --- names ---

@pytest.mark.parametrize("name,expected", [
    (MLKEM, ["X25519MLKEM768 key-exchange"]),                       # the same hybrid that TLS calls X25519MLKEM768
    ("mlkem768nistp256-sha256", ["SecP256r1MLKEM768 key-exchange"]),
    ("mlkem1024nistp384-sha384", ["SecP384r1MLKEM1024 key-exchange"]),
    (NTRU + "@openssh.com", ["X25519SNTRUP761 key-exchange"]),
    (CURVE + "@libssh.org", ["ECDH-X25519 key-exchange"]),
    ("ecdh-sha2-nistp384", ["ECDH-P-384 key-exchange"]),
    ("diffie-hellman-group14-sha1", ["DH-2048 key-exchange", "SHA-1 hash"]),
    ("diffie-hellman-group16-sha512", ["DH-4096 key-exchange"]),
    ("diffie-hellman-group-exchange-sha256", ["DH key-exchange"]),
    ("ssh-ed25519", ["EdDSA-Ed25519 signature"]),
    ("ssh-ed25519-cert-v01@openssh.com", ["EdDSA-Ed25519 signature"]),
    ("sk-ecdsa-sha2-nistp256@openssh.com", ["ECDSA-P-256 signature"]),
    ("rsa-sha2-512", ["RSA PKCS1v15 signature"]),
    ("ssh-rsa", ["RSA PKCS1v15 signature", "SHA-1 hash"]),
    ("ssh-mldsa44-ed25519", ["ML-DSA-44 with Ed25519 signature"]),          # OpenSSH 10.6 turned this one on
    ("ssh-mldsa44-ed25519@openssh.com", ["ML-DSA-44 with Ed25519 signature"]),
    ("ssh-mldsa87-p384-cert", ["ML-DSA-87 with P-384 signature"]),
    ("aes256-gcm@openssh.com", ["AES-256 GCM cipher"]),
    ("aes128-ctr", ["AES-128 CTR cipher"]),
    ("3des-cbc", ["3DES CBC cipher"]),
    ("chacha20-poly1305@openssh.com", ["ChaCha20-Poly1305 cipher"]),
    ("hmac-sha2-256-etm@openssh.com", ["HMAC-SHA256 mac"]),
    ("hmac-sha1", ["HMAC-SHA1 mac"]),
    ("ext-info-s", []), ("kex-strict-s-v00@openssh.com", []), ("none", []),     # signals, not algorithms
])
def test_ssh_names_become_the_shared_identities(name, expected):
    assert [i.name for i in ssh_identities(name)] == expected


def test_an_unknown_ssh_name_is_kept_as_unresolved():
    assert not ssh_identities("something-new@example.com")[0].resolved


def test_sntrup_protects_but_is_not_a_finished_nist_standard():
    assert SNTRUP.post_quantum and SNTRUP.pre_standard and not SNTRUP.quantum_vulnerable


def test_the_way_back_to_an_ssh_name():
    assert ssh_name(HYBRID) == MLKEM and ssh_name(X25519) == CURVE


# --- the live endpoint ---

def test_one_answer_lists_everything_the_server_accepts(speak):
    r = ask(speak, f"{MLKEM},{CURVE},kex-strict-s-v00@openssh.com", keys="ssh-ed25519,ssh-rsa", ciphers="aes128-ctr,3des-cbc")
    assert r.protocol == "SSH" and not r.inconclusive
    assert [f.identity for f in r.accepted] == [HYBRID, X25519]
    assert {f.evidence for f in r.accepted + r.also} == {"accepted"}
    assert group_identity("P-256") in r.refused and HYBRID not in r.refused
    assert {"EdDSA-Ed25519 signature", "SHA-1 hash", "3DES CBC cipher"} <= {f.identity.name for f in r.also}


def test_lines_before_the_banner_are_allowed(speak):
    r = probe("127.0.0.1", speak(b"Authorised use only\r\nSSH-2.0-test\r\n", packet(kexinit(CURVE))))
    assert [f.identity for f in r.accepted] == [X25519]


@pytest.mark.parametrize("banner,after", [
    (b"HTTP/1.1 400 Bad Request\r\n\r\n", b""),
    (b"SSH-2.0-test\r\n", b""),
    (b"SSH-2.0-test\r\n", b"\xff" * 40),
    (b"SSH-2.0-test\r\n", packet(b"\x01\0\0\0\x02" + b"\0" * 8)),                       # a disconnect message
    (b"SSH-2.0-test\r\n", packet(b"\x14" + b"\0" * 16 + b"\0\0\xff\xff")),              # a list longer than the message
    (b"x" * 300000, b""),
], ids=["web server", "silent", "noise", "disconnect", "broken list", "endless line"])
def test_anything_else_is_inconclusive_and_never_a_refusal(speak, banner, after):
    r = probe("127.0.0.1", speak(banner, after), timeout=1)
    assert r.inconclusive and not r.accepted and not r.refused


def test_a_closed_port_is_inconclusive():
    with socket.create_server(("127.0.0.1", 0)) as s:
        port = s.getsockname()[1]
    assert probe("127.0.0.1", port, timeout=1).inconclusive


def test_only_lab_addresses_are_asked():
    with pytest.raises(NotInLab):
        probe("8.8.8.8", 22)


# --- what a client gets ---

def client(kex, name="c", **more):
    return SshClient(name, kexinit(kex, **more))


@pytest.mark.parametrize("server,asks,result,identity", [
    (f"{CURVE},{MLKEM}", f"{MLKEM},{CURVE}", "post-quantum", HYBRID),       # the client's order decides, not the server's
    (f"{MLKEM},{CURVE}", f"{CURVE},{MLKEM}", "classical", X25519),
    (f"{MLKEM},{NTRU}", f"{NTRU},{CURVE}", "post-quantum", SNTRUP),
    (MLKEM, CURVE, "refused", None),
    (f"{CURVE},kex-strict-s-v00@openssh.com", "kex-strict-s-v00@openssh.com,ecdh-sha2-nistp256", "refused", None),
])
def test_the_first_choice_of_the_client_that_the_server_has(speak, server, asks, result, identity):
    got = agree(client(asks), ask(speak, server))
    assert (got.result, got.identity) == (result, identity)


@pytest.mark.parametrize("more", [{"keys": "ssh-rsa"}, {"ciphers": "3des-cbc"}])
def test_no_common_host_key_or_cipher_also_means_refused(speak, more):
    assert agree(client(CURVE, **more), ask(speak, CURVE)).result == "refused"


def test_what_a_client_supports():
    c = client(f"{CURVE},{MLKEM},ext-info-c")
    assert c.offers == {HYBRID, X25519} and c.classical_first and not c.checks_ml_dsa and c.protocol == "SSH"


def test_an_ssh_client_survives_saving_and_loading(tmp_path):
    save(client(MLKEM, "phone"), tmp_path / "phone.hello", "a test")
    assert load(tmp_path / "phone.hello") == client(MLKEM, "phone")


def test_recording_refuses_something_that_is_not_ssh():
    def browser(port):
        threading.Thread(target=lambda: socket.create_connection(("127.0.0.1", port)).sendall(b"\x16\x03\x01\0\x05hello\r\n"), daemon=True).start()
    with pytest.raises(ValueError, match="not an SSH client"):
        record_ssh(timeout=5, ready=browser)


def test_a_recording_keeps_the_lists_and_blanks_the_random_value():
    def visit(port):
        def talk():
            with socket.create_connection(("127.0.0.1", port)) as s:
                s.sendall(b"SSH-2.0-test\r\n" + packet(kexinit(MLKEM)))
                s.recv(200)
        threading.Thread(target=talk, daemon=True).start()
    message = record_ssh(timeout=5, ready=visit)
    assert message[1:17] == bytes(16) and message[17:] == kexinit(MLKEM)[17:]


# --- configuration ---

def conf(text, folder=None):
    return scan_sshd_config(text, "sshd_config", folder)


def test_sshd_config_gives_port_list_and_line():
    block = conf(f"# ours\nPort 2222\nListenAddress 127.0.0.1\nKexAlgorithms {MLKEM},{CURVE}\nCiphers aes128-ctr\n").servers[0]
    assert block.listens == [("127.0.0.1", 2222, True)] and block.protocol == "SSH"
    assert [(f.identity, f.where) for f in block.groups] == [(HYBRID, "sshd_config:4"), (X25519, "sshd_config:4")]
    assert [f.identity.name for f in block.also] == ["AES-128 CTR cipher"]


@pytest.mark.parametrize("text,listens", [
    ("", [("*", 22, True)]),
    ("port = 2200\nPORT 2201", [("*", 2200, True), ("*", 2201, True)]),
    ("ListenAddress 10.0.0.5:2022\nPort 22", [("10.0.0.5", 2022, True)]),
    ("ListenAddress [::1]:2022", [("::1", 2022, True)]),
])
def test_where_sshd_listens(text, listens):
    assert conf(text).servers[0].listens == listens


def test_the_first_value_wins_and_match_blocks_are_left_out():
    block = conf(f"KexAlgorithms {CURVE}\nKexAlgorithms {MLKEM}\nMatch User x\nCiphers 3des-cbc\n").servers[0]
    assert [f.identity for f in block.groups] == [X25519] and not block.also


@pytest.mark.parametrize("sign", "+-^")
def test_a_change_to_the_default_list_is_a_gap_and_not_a_guess(sign):
    r = conf(f'KexAlgorithms "{sign}{MLKEM}"')
    assert r.servers[0].groups is None and any("sshd_config:1" in g and "OpenSSH version" in g for g in r.gaps)


def test_included_files_are_read_in_place(tmp_path):
    (tmp_path / "d").mkdir()
    (tmp_path / "d" / "a.conf").write_text(f"KexAlgorithms {MLKEM}\n")
    r = conf(f"Include d/*.conf\nInclude /etc/missing.conf\nKexAlgorithms {CURVE}", tmp_path)
    assert r.servers[0].groups[0].where == "d/a.conf:1" and any("missing.conf" in g for g in r.gaps)


# --- linking and rules ---

def route(text, service="vault"):
    block = conf("Port 2222\n" + text).servers[0]
    return Route("127.0.0.1:2222", service, block, protocol="SSH")


def test_ssh_and_tls_blocks_never_mix():
    ssh, tls = conf("Port 2222").servers[0], conf("Port 2222").servers[0]
    tls.protocol = "TLS"
    links = link([Service("vault", [(2222, "the owner")])], [tls, ssh], ["127.0.0.1:2222"], ssh={"127.0.0.1:2222"})
    assert [(r.server, r.service, r.protocol, r.governor) for r in links.routes] == [(ssh, "vault", "SSH", None)]


def found(speak, text, live, clients=()):
    result = ask(speak, live)
    result.clients = [agree(c, result) for c in clients]
    return route(text), result, on_route(route(text), [], result)


@pytest.mark.parametrize("text,live,kind,declared", [
    (f"KexAlgorithms {MLKEM},{CURVE}", f"{MLKEM},{CURVE}", "open-fallback", "yes"),
    (f"KexAlgorithms {MLKEM}", f"{MLKEM},{CURVE}", "hidden-fallback", "no"),
    ("", f"{MLKEM},{CURVE}", "hidden-fallback", "unknown"),
    (f"KexAlgorithms {MLKEM}", CURVE, "blocked-upgrade", None),
    (f"KexAlgorithms {CURVE},ecdh-sha2-nistp256", CURVE, "config-drift", None),
])
def test_the_same_rules_hold_for_ssh(speak, text, live, kind, declared):
    _, _, c = found(speak, text, live)
    assert [(x.type, x.declared) for x in c] == [(kind, declared)]
    assert not any(w in x.fix + str(x.evidence) for x in c for w in ("OpenSSL", "TLS", "ssl_", "proxy"))


def test_a_client_that_asks_for_classical_first_is_told_to_change(speak):
    _, _, c = found(speak, f"KexAlgorithms {MLKEM},{CURVE}", f"{MLKEM},{CURVE}", [client(f"{CURVE},{MLKEM}", "odd")])
    down = next(x for x in c if x.type == "silent-downgrade")
    assert "KexAlgorithms" in down.fix and "odd" in down.fix and "OpenSSL" not in down.fix


def plan(r, result, c):
    return {s.kind: s for s in migration_steps([(r, result, [])], [], c)}


def test_the_plan_writes_an_ssh_list_and_keeps_what_works(speak):
    steps = plan(*found(speak, f"KexAlgorithms {CURVE},ecdh-sha2-nistp256", f"{CURVE},ecdh-sha2-nistp256", [client(CURVE, "old")]))
    assert steps["allow"].setting == {"where": "sshd_config:2", "directive": "KexAlgorithms", "groups": f"{MLKEM},{CURVE},ecdh-sha2-nistp256"}
    assert "OpenSSH 9.9" in steps["allow"].note and MLKEM in steps["client"].action
    assert steps["close"].needs[-1] == steps["client"].key


def test_without_a_list_in_the_file_the_live_list_is_written_down(speak):
    steps = plan(*found(speak, "", f"{CURVE}@libssh.org,{CURVE}", [client(CURVE)]))
    assert steps["allow"].setting["groups"] == f"{MLKEM},{CURVE}@libssh.org,{CURVE}"


def test_restarting_into_a_stricter_file_would_lock_a_client_out_so_the_plan_widens_it(speak):
    steps = plan(*found(speak, f"KexAlgorithms {MLKEM}", CURVE, [client(CURVE, "old"), client(f"{MLKEM},{CURVE}", "new")]))
    assert steps["allow"].setting["groups"] == f"{MLKEM},{CURVE}" and "old" in steps["allow"].action


def test_a_client_that_only_has_sntrup_keeps_its_access(speak):
    steps = plan(*found(speak, f"KexAlgorithms {NTRU},{CURVE}", f"{NTRU},{CURVE}", [client(f"{NTRU},{CURVE}", "middle")]))
    assert steps["client"].key == "client|middle|hostkey" and "allow" in steps     # no step for its key exchange


def test_closing_advice_counts_sntrup_as_enough_to_stay_connected(speak):
    _, _, c = found(speak, f"KexAlgorithms {MLKEM},{NTRU},{CURVE}", f"{MLKEM},{NTRU},{CURVE}", [client(f"{NTRU},{CURVE}", "middle")])
    assert "would lose access" not in c[0].fix and "remove the classical groups" in c[0].fix


def host_keys(speak, keys, *clients):
    result = ask(speak, MLKEM, keys=keys)
    result.clients = [agree(c, result) for c in clients]
    return {s.key.rpartition("|")[0] if s.key.startswith("hostkey") else s.key: s for s in migration_steps([(route(f"KexAlgorithms {MLKEM}"), result, [])], [], [])}


def test_a_new_host_key_is_added_beside_the_old_one_before_clients_change(speak):
    steps = host_keys(speak, "ssh-ed25519", client(MLKEM, "old"), client(MLKEM, "new", keys="ssh-mldsa44-ed25519,ssh-ed25519"))
    add, close = steps["hostkey-add"], steps["hostkey-close"]
    assert "ssh-mldsa44-ed25519" in add.action and "OpenSSH 10.6" in add.note and not add.needs
    assert close.needs == [add.key, "client|old|hostkey"] and "client|new|hostkey" not in steps


def test_a_server_that_has_a_post_quantum_host_key_only_drops_the_old_one(speak):
    steps = host_keys(speak, "ssh-mldsa44-ed25519,ssh-ed25519")
    assert "hostkey-add" not in steps and "EdDSA-Ed25519" in steps["hostkey-close"].action
    assert not [k for k in host_keys(speak, "ssh-mldsa44-ed25519", client(MLKEM, keys="ssh-mldsa44-ed25519")) if k.startswith("hostkey")]


def test_nobody_recorded_means_finding_out_first(speak):
    assert "learn|127.0.0.1:2222" in host_keys(speak, "ssh-ed25519")["hostkey-close"].needs


# --- a whole scan ---

def test_a_scan_with_an_ssh_endpoint(speak, tmp_path):
    port = speak(b"SSH-2.0-test\r\n", packet(kexinit(f"{MLKEM},{CURVE}")))
    (tmp_path / "sshd_config").write_text(f"Port {port}\nKexAlgorithms {MLKEM}\n")
    save(client(CURVE, "old"), tmp_path / "old.hello", "x")
    shutil.copy(Path(__file__).parent.parent / "lab" / "clients" / "chrome-159.hello", tmp_path / "browser.hello")
    (tmp_path / "estate.toml").write_text(f'''ssh_configs = ["sshd_config"]
endpoints = ["ssh://127.0.0.1:{port}"]
clients = ["old.hello", "browser.hello"]
[[services]]
name = "vault"
port = {port}
''')
    scan = run_scan(tmp_path / "estate.toml")
    r = scan["routes"][0]
    assert (r["protocol"], r["service"], r["endpoint"], r["clients"][0]["result"]) == ("SSH", "vault", f"127.0.0.1:{port}", "classical")
    assert [c["client"] for c in r["clients"]] == ["old"]                   # a browser does not speak SSH
    assert [c["type"] for c in scan["contradictions"]] == ["hidden-fallback"]
    assert "EdDSA-Ed25519 signature" in scan["services"][0]["assets"]
    steps = {s["key"].split("|")[0]: s for s in scan["steps"] if s["kind"] == "certificate"}
    assert steps["hostkey-add"]["wave"] == 1 and "vault|EdDSA-Ed25519 signature" in steps["hostkey-close"]["closes"]


def test_a_missing_ssh_configuration_is_explained(tmp_path):
    (tmp_path / "estate.toml").write_text('ssh_configs = ["nope"]')
    with pytest.raises(EstateError, match="nope"):
        run_scan(tmp_path / "estate.toml")


# --- against real OpenSSH ---

real = pytest.mark.skipif(not find_sshd(), reason="needs OpenSSH 9.9 or later")


@pytest.fixture(scope="module")
def recorded_clients():
    def one(item):
        name, path = item
        start = lambda port: subprocess.Popen(connect(path, port), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return SshClient(name, record_ssh(timeout=15, ready=start)), path
    return [one(i) for i in find_clients().items()]


@real
def test_our_prediction_matches_what_real_clients_get(recorded_clients):
    lists = [f"{MLKEM},{CURVE}", MLKEM, f"{CURVE},{NTRU}", "ecdh-sha2-nistp256,diffie-hellman-group14-sha256"]
    with ThreadPoolExecutor(4) as pool:
        servers = list(pool.map(lambda g: SshServer(g).start(), lists))
        try:
            for server in servers:
                result = probe("127.0.0.1", server.port)
                assert not result.inconclusive and recorded_clients
                for c, path in recorded_clients:
                    got, true = agree(c, result), really_gets(path, server.port)
                    assert got.identity == (ssh_identities(true)[0] if true else None), (c.name, server.groups, true)
        finally:
            list(pool.map(SshServer.stop, servers))


@real
def test_the_server_really_stops_and_leaves_no_key():
    server = SshServer(CURVE).start()
    server.stop()
    assert server.process.poll() is not None and probe("127.0.0.1", server.port, timeout=1).inconclusive


def test_names_that_are_broken_today_get_their_own_step(speak):
    weak = "diffie-hellman-group14-sha1"
    able, stuck = client("curve25519-sha256", "able"), client(weak, "stuck")
    r = Route(None, "vault", None, protocol="SSH")
    answer = ask(speak, f"curve25519-sha256,{weak}")
    r.endpoint = answer.address
    for clients, needs in (([able], []), ([able, stuck], ["client|stuck|weak"])):
        answer.clients[:] = [agree(c, answer) for c in clients]
        items = rank("vault", Facts(), answer.accepted + answer.also)
        found = migration_steps([(r, answer, [])], items, [])
        step = next(s for s in found if s.key == f"close|weak|{r.endpoint}")
        assert weak in step.action and "curve25519" not in step.action and "vault|SHA-1 hash" in step.closes
        assert [n for n in step.needs if n.startswith("client")] == needs
    assert {i.key for i in items} <= {k for s in found for k in s.closes}
