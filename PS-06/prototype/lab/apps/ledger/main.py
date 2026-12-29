from http.server import HTTPServer

HTTPServer(("127.0.0.1", 15009), None).serve_forever()
