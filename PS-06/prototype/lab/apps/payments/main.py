from http.server import HTTPServer
import ssl

import jwt
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from Crypto.PublicKey import RSA
from Crypto.Signature import pkcs1_15

context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.set_groups("X25519MLKEM768")          # the developer believes this service is quantum-safe


def receipts(data, digest):
    """Three libraries, one algorithm: RSA-2048 with PKCS#1 v1.5."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    first = key.sign(data, padding.PKCS1v15(), hashes.SHA256())
    second = jwt.encode({"d": 1}, key, algorithm="RS256")
    other = RSA.generate(2048)
    return first, second, pkcs1_15.new(other).sign(digest)


HTTPServer(("127.0.0.1", 15001), None).serve_forever()
