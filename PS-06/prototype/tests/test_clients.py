import socket
import subprocess
import threading
from pathlib import Path

import pytest

from cbomviews.clients import Client, Outcome, load, record, replay, save
from cbomviews.contradictions import on_route
from cbomviews.endpoint_tls import NotInLab, probe
from cbomviews.identity import group_identity
from cbomviews.link import Route
from cbomviews.config_nginx import scan_config
from lab.tls_server import LabServer, find_openssl

LAB_CLIENTS = Path(__file__).parent.parent / "lab" / "clients"
HYBRID, X25519 = group_identity("X25519MLKEM768"), group_identity("X25519")


def recorded(name, *args):
    """Record a real OpenSSL client."""
    def connect(port):
        threading.Thread(target=lambda: subprocess.run(
            [find_openssl(), "s_client", "-connect", f"127.0.0.1:{port}", *args],
            stdin=subprocess.DEVNULL, capture_output=True, timeout=20)).start()
    return Client(name, record(timeout=15, ready=connect))


@pytest.fixture(scope="module")
def modern():
    return recorded("modern", "-servername", "recorded.lab")


@pytest.fixture(scope="module")
def old():
    return recorded("old", "-groups", "X25519:P-256")


def test_a_recorded_client_shows_what_it_supports(modern, old):
    assert HYBRID in modern.offers and X25519 in modern.offers
    assert old.offers == {X25519, group_identity("P-256")}
    assert modern.checks_ml_dsa


def test_saved_and_loaded_client_is_the_same(modern, tmp_path):
    save(modern, tmp_path / "modern.hello", "OpenSSL, recorded in a test")
    assert load(tmp_path / "modern.hello") == modern
    assert (tmp_path / "modern.hello").read_text().startswith("# OpenSSL, recorded in a test\n")


@pytest.mark.parametrize("text", ["", "zz", "1603010005010000", "# only a comment", "02000001ff"])
def test_a_file_that_is_not_a_client_hello_is_explained(tmp_path, text):
    (tmp_path / "bad.hello").write_text(text)
    with pytest.raises(ValueError, match="bad.hello"):
        load(tmp_path / "bad.hello")


def test_recording_gives_up_after_a_while():
    with pytest.raises(TimeoutError):
        record(timeout=.2)


def test_recording_ignores_a_connection_that_is_not_tls():
    def connect(port):
        with socket.create_connection(("127.0.0.1", port)) as s:
            s.sendall(b"GET / HTTP/1.1\r\n\r\n")
    with pytest.raises(ValueError, match="not a TLS client"):
        record(timeout=5, ready=connect)


@pytest.mark.parametrize("groups,modern_gets,old_gets", [
    ("X25519MLKEM768:X25519", "post-quantum", "classical"),
    ("X25519MLKEM768", "post-quantum", "refused"),
    ("X25519", "classical", "classical"),
])
def test_replay_shows_what_each_client_gets(serve, modern, old, groups, modern_gets, old_gets):
    port = serve(groups)
    assert (replay(modern, "127.0.0.1", port).result, replay(old, "127.0.0.1", port).result) == (modern_gets, old_gets)


def test_replay_agrees_with_a_real_handshake(serve, modern):
    port = serve("X25519MLKEM768:X25519")
    real = subprocess.run([find_openssl(), "s_client", "-connect", f"127.0.0.1:{port}"], stdin=subprocess.DEVNULL,
                          capture_output=True, text=True, timeout=20).stdout
    assert "X25519MLKEM768" in real and replay(modern, "127.0.0.1", port).identity == HYBRID


def test_tls12_counts_as_classical(serve, old):
    port = serve("X25519", ("TLSv1.2",))
    o = replay(old, "127.0.0.1", port)
    assert (o.result, o.identity.family) == ("classical", "ECDH")


def test_the_site_name_is_replaced(modern):
    assert b"recorded.lab" in modern.hello
    sent = modern.addressed_to("pay.lab")
    assert b"pay.lab" in sent and b"recorded.lab" not in sent
    assert Client("again", sent[5:]).offers == modern.offers
    assert b"recorded.lab" not in modern.addressed_to(None)


def test_replay_never_leaves_the_lab(modern):
    with pytest.raises(NotInLab):
        replay(modern, "8.8.8.8", 443)


def test_no_answer_is_unclear_and_not_refused(modern):
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    assert replay(modern, "127.0.0.1", port).result == "unclear"


# The rules that use it.

def compare(port, configured, clients):
    server, = scan_config(f"http {{ server {{ listen {port} ssl; ssl_protocols TLSv1.3; ssl_ecdh_curve {configured}; }} }}", "nginx.conf").servers
    result = probe("127.0.0.1", port)
    result.clients = [replay(c, "127.0.0.1", port) for c in clients]
    return {c.type: c for c in on_route(Route(result.address, "svc", server), [], result)}


def test_both_sides_support_post_quantum_but_settle_on_classical(serve, modern, old):
    """Every group is accepted, so a scan that only lists groups would call this endpoint ready."""
    port = serve("X25519:X25519MLKEM768", prefer=True)
    c = compare(port, "X25519:X25519MLKEM768", [modern, old])["silent-downgrade"]
    assert c.summary == "1 of 2 recorded clients supports X25519MLKEM768 but gets ECDH-X25519"
    assert any("modern" in e for e in c.evidence) and not any("old" in e for e in c.evidence)
    assert "first" in c.fix and "nginx.conf:1" in c.fix


def test_no_silent_downgrade_when_the_client_gets_post_quantum(serve, modern, old):
    assert "silent-downgrade" not in compare(serve("X25519MLKEM768:X25519"), "X25519MLKEM768:X25519", [modern, old])


def test_fallback_names_the_clients_that_would_be_locked_out(serve, modern, old):
    port = serve("X25519MLKEM768:X25519")
    c = compare(port, "X25519MLKEM768:X25519", [modern, old])["open-fallback"]
    assert c.fix.startswith("First update old, which would lose access. Then remove the classical groups")
    assert any("old gets ECDH-X25519" in e for e in c.evidence)


def test_a_client_that_is_already_refused_has_no_access_to_lose(serve, modern, old):
    """With TLS 1.3 on, a client without a common group is refused, even though TLS 1.2 would have worked for it."""
    port = serve("X25519MLKEM768", ("TLSv1.2", "TLSv1.3"))
    real = subprocess.run([find_openssl(), "s_client", "-connect", f"127.0.0.1:{port}", "-groups", "X25519:P-256"],
                          stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=20)
    assert "alert handshake failure" in real.stderr and replay(old, "127.0.0.1", port).result == "refused"
    c = compare(port, "X25519MLKEM768", [modern, old])["hidden-fallback"]
    assert "lose access" not in c.fix and "None of the 2 recorded clients needs it" in c.fix


def test_fallback_that_no_recorded_client_needs_can_be_closed_now(serve, modern):
    port = serve("X25519MLKEM768:X25519")
    c = compare(port, "X25519MLKEM768:X25519", [modern])["open-fallback"]
    assert c.fix.startswith("The recorded client does not need it")


@pytest.fixture(scope="module")
def hesitant():
    """It supports post-quantum but asks for classical first."""
    return recorded("hesitant", "-groups", "*X25519:X25519MLKEM768")


def test_a_client_that_asks_for_classical_first_is_not_blamed_on_the_server(serve, hesitant):
    port = serve("X25519MLKEM768:X25519", prefer=True)
    c = compare(port, "X25519MLKEM768:X25519", [hesitant])["silent-downgrade"]
    assert "hesitant asks for classical first" in c.fix and "server prefers" not in c.fix


def test_the_server_can_still_insist_as_the_fix_says(serve, hesitant):
    """The fix names '/', which makes OpenSSL 3.5 ask such a client again instead of settling."""
    assert replay(hesitant, "127.0.0.1", serve("X25519MLKEM768/X25519", prefer=True)).result == "post-quantum"


def test_a_client_that_gave_no_clear_answer_is_not_counted(serve, modern, old):
    port = serve("X25519:X25519MLKEM768", prefer=True)
    server, = scan_config(f"server {{ listen {port} ssl; ssl_protocols TLSv1.3; ssl_ecdh_curve X25519:X25519MLKEM768; }}", "nginx.conf").servers
    result = probe("127.0.0.1", port)
    result.clients = [replay(modern, "127.0.0.1", port), Outcome(old, "unclear", None, "timeout")]
    found = {c.type: c for c in on_route(Route(result.address, "svc", server), [], result)}
    assert found["silent-downgrade"].summary.startswith("1 of 1 recorded clients")


@pytest.mark.parametrize("path", sorted(LAB_CLIENTS.glob("*.hello")), ids=lambda p: p.stem)
def test_the_lab_clients_can_be_loaded_and_name_no_site(path):
    client = load(path)
    assert client.offers and b"localhost" not in client.hello


@pytest.fixture
def always_answers():
    """A server that sends the same bytes to everyone."""
    with socket.create_server(("127.0.0.1", 0)) as server:
        def start(answer):
            def loop():
                while True:
                    try:
                        connection, _ = server.accept()
                    except OSError:
                        return
                    with connection:
                        connection.recv(4096)
                        connection.sendall(answer)
            threading.Thread(target=loop, daemon=True).start()
            return server.getsockname()[1]
        yield start


def test_a_server_that_is_broken_did_not_refuse(always_answers, modern):
    port = always_answers(bytes.fromhex("15030300020250"))          # alert 80, internal error
    assert (replay(modern, "127.0.0.1", port).result, replay(modern, "127.0.0.1", port).detail) == ("unclear", "alert 80")
