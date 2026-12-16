#!/usr/bin/env python3
"""Synthetic loopback services. Serve no files and record no requests."""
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


def main(argv=None):
    args = sys.argv[1:] if argv is None else list(argv)
    if not args:
        port, label = 19485, "local-demo"
    elif args == ["--hosted"]:
        port, label = 19485, "aws-demo"
    elif args == ["--replica"]:
        port, label = 19486, "aws-demo-replica"
    else:
        print("usage: status.py [--hosted | --replica]", file=sys.stderr)
        return 2
    with Service(("127.0.0.1", port), Status) as server:
        server.label = label
        server.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
