import ssl
from http.server import HTTPServer

context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.set_groups("X25519MLKEM768:X25519")
HTTPServer(("127.0.0.1", 15081), None).serve_forever()
