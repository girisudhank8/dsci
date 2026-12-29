from http.server import HTTPServer
from Crypto.Cipher import AES, DES3       # DES3 was replaced but the import stayed

# TODO: remove hashlib.md5(data) and RSA-1024 from the old docs
NOTE = "we no longer use rc4 or sha1"


def seal(key, data):
    return AES.new(key, AES.MODE_GCM).encrypt(data)


HTTPServer(("127.0.0.1", 15004), None).serve_forever()
