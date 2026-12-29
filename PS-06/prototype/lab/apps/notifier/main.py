from http.server import HTTPServer
import ssl

outgoing = ssl.create_default_context()
outgoing.set_groups("X25519MLKEM768")         # for calls we make, not for our own endpoint


HTTPServer(("127.0.0.1", 15008), None).serve_forever()
