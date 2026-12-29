import socket
import threading

import pytest

from cbomviews.endpoint_tls import RETRY, NotInLab, check_lab_address, probe


def accepted(result):
    return sorted(f.identity.name for f in result.accepted)


def test_lists_every_group_not_just_the_preferred_one(serve):
    r = probe("127.0.0.1", serve("X25519MLKEM768:X25519:P-256"))
    assert accepted(r) == ["ECDH-P-256 key-exchange", "ECDH-X25519 key-exchange", "X25519MLKEM768 key-exchange"]
    assert r.preferred.name == "X25519MLKEM768 key-exchange"


def test_hybrid_only_server(serve):
    r = probe("127.0.0.1", serve("X25519MLKEM768"))
    assert accepted(r) == ["X25519MLKEM768 key-exchange"]
    assert "ECDH-X25519 key-exchange" in {i.name for i in r.refused}


def test_classical_only_server_refuses_post_quantum(serve):
    r = probe("127.0.0.1", serve("X25519:P-256"))
    assert "X25519MLKEM768 key-exchange" in {i.name for i in r.refused}
    assert not any(f.identity.post_quantum for f in r.accepted)


def test_tls12_rsa_key_exchange_is_found_behind_hybrid_only_groups(serve):
    r = probe("127.0.0.1", serve("X25519MLKEM768", ("TLSv1.2", "TLSv1.3")))
    assert "RSA key-transport key-exchange" in accepted(r)
    assert any(f.symbol.startswith("TLSv1.2") for f in r.accepted)


def test_closed_port_is_inconclusive_not_refused():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    r = probe("127.0.0.1", port, timeout=1)
    assert r.accepted == [] and r.refused == []
    assert r.inconclusive


def test_server_that_is_not_tls_is_inconclusive():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen(50)

    def answer():
        while True:
            try:
                c, _ = s.accept()
            except OSError:
                return
            with c:
                c.recv(4096)
                c.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n")

    threading.Thread(target=answer, daemon=True).start()
    r = probe("127.0.0.1", s.getsockname()[1], timeout=1)
    s.close()
    assert r.accepted == [] and r.refused == []


@pytest.mark.parametrize("address", ["8.8.8.8", "example.com", "0.0.0.0", "169.254.169.254", "10.0.0.5"])
def test_addresses_outside_the_lab_are_never_probed(address):
    with pytest.raises(NotInLab):
        check_lab_address(address, [])


def test_private_range_must_be_listed():
    check_lab_address("10.0.0.5", ["10.0.0.0/24"])
    with pytest.raises(NotInLab):
        check_lab_address("10.0.1.5", ["10.0.0.0/24"])


def test_public_range_is_refused_even_if_listed():
    with pytest.raises(NotInLab):
        check_lab_address("8.8.8.8", ["8.0.0.0/8"])


def test_probe_itself_enforces_the_lab_rule():
    with pytest.raises(NotInLab):
        probe("8.8.8.8", 443)


def test_old_draft_hybrid_group_is_recognised():
    """No current OpenSSL offers this group, so a small stand-in answers as RFC 8446 says a server must."""
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen(50)

    def answer():
        while True:
            try:
                c, _ = s.accept()
            except OSError:
                return
            with c:
                hello = c.recv(4096)
                if b"\x00\x0a\x00\x04\x00\x02\x63\x99" in hello:        # offers only group 0x6399
                    ext = b"\x00\x2b\x00\x02\x03\x04" + b"\x00\x33\x00\x02\x63\x99"
                    body = b"\x03\x03" + RETRY + b"\x00" + b"\x13\x01" + b"\x00" + len(ext).to_bytes(2, "big") + ext
                    message = b"\x02" + len(body).to_bytes(3, "big") + body
                    c.sendall(b"\x16\x03\x03" + len(message).to_bytes(2, "big") + message)
                else:
                    c.sendall(b"\x15\x03\x03\x00\x02\x02\x28")          # handshake_failure
    threading.Thread(target=answer, daemon=True).start()
    r = probe("127.0.0.1", s.getsockname()[1], timeout=1)
    s.close()
    assert accepted(r) == ["X25519Kyber768Draft00 key-exchange"]
