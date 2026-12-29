import os
from http.server import HTTPServer

HTTPServer(("127.0.0.1", int(os.environ["PORT"])), None).serve_forever()
