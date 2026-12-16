#!/usr/bin/env python3
"""Synthetic loopback service. Serve no files and record no requests."""
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import sys


class Status(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path not in ("/status", "/status?detail=1", "/"):
            self.send_error(404)
            return
        result = {"status": "ok", "client": self.server.label}
        if self.path == "/status?detail=1":
            result.update(path="/status", detail=1)
        body = (json.dumps(result) + "\n").encode()
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.send_header("cache-control", "no-store")
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    do_HEAD = do_GET


class Service(HTTPServer):
    def get_request(self):
        sock, addr = super().get_request()
        sock.settimeout(3)
        return sock, addr


if __name__ == "__main__":
    with Service(("127.0.0.1", 19485), Status) as server:
        server.label = "aws-demo" if sys.argv[1:] == ["--hosted"] else "local-demo"
        server.serve_forever()
