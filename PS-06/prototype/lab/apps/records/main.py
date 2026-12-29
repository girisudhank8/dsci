from http.server import HTTPServer
import hashlib


def fingerprint(data):
    return hashlib.md5(data).hexdigest()


HTTPServer(("127.0.0.1", 15002), None).serve_forever()
