from http.server import HTTPServer

HTTPServer(("127.0.0.1", 15010), None).serve_forever()
