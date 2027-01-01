from http.server import HTTPServer

HTTPServer(("127.0.0.1", 15017), None).serve_forever()
