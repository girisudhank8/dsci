from http.server import HTTPServer
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def seal(key, nonce, data):
    return AESGCM(key).encrypt(nonce, data, None)


HTTPServer(("127.0.0.1", 15003), None).serve_forever()
