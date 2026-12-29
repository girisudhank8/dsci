import pytest

from lab.tls_server import LabServer, find_openssl, make_certificate


@pytest.fixture(scope="session")
def certificate(tmp_path_factory):
    if not find_openssl():
        pytest.skip("needs OpenSSL 3.5 or later")
    return make_certificate(tmp_path_factory.mktemp("certs"), "test", "rsa:2048")


@pytest.fixture
def serve(certificate):
    running = []

    def start(groups, protocols=("TLSv1.3",), prefer=False):
        server = LabServer(certificate, groups, protocols, prefer=prefer).start()
        running.append(server)
        return server.port

    yield start
    for server in running:
        server.stop()
