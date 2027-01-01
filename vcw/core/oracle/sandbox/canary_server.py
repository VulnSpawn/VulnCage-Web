import json
import os
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LIMIT = 65536
LOOPBACK = ("127.0.0.1", "::1")
LOG_MAX = 64 * 1024 * 1024
SECRET = os.environ.get("CANARY_SECRET", "").encode()
LOG = os.environ.get("CANARY_LOG", "/log/canary.jsonl")
PORT = int(os.environ.get("CANARY_PORT", "8080"))
_out = open(LOG, "a", buffering=1, encoding="utf-8")
_written = 0


def _log(record: dict) -> None:
    global _written
    try:
        line = json.dumps(record) + "\n"
        _written += len(line)
        if _written > LOG_MAX:
            raise OverflowError("canary log cap reached")
        _out.write(line)
    except BaseException:
        os._exit(70)  # never answer a request that was not logged


def _length(value) -> int:
    try:
        return max(0, min(int(value or 0), LIMIT))
    except ValueError:
        return 0


class CanaryHandler(BaseHTTPRequestHandler):
    def _handle(self):
        rid = f"{time.time_ns()}-{id(self)}"
        _log({"id": rid, "time": time.time(), "src_ip": self.client_address[0], "method": self.command,
              "path": self.path, "headers": [[k, v] for k, v in self.headers.items()], "body": ""})
        length = _length(self.headers.get("Content-Length"))
        body = self.rfile.read(length) if length else b""
        if body:
            _log({"id": rid, "time": time.time(), "src_ip": self.client_address[0], "method": self.command,
                  "path": self.path, "headers": [], "body": body.decode("utf-8", "replace")})
        reply = SECRET or b"ok"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(reply)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(reply)

    do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = do_HEAD = do_OPTIONS = _handle

    def log_message(self, *args):
        pass


class Server(ThreadingHTTPServer):
    def verify_request(self, request, client_address) -> bool:
        if client_address[0] not in LOOPBACK:
            _log({"id": f"{time.time_ns()}-conn", "time": time.time(), "src_ip": client_address[0], "conn": True})
        return True


if __name__ == "__main__":
    sys.stdout.write(f"canary listening on {PORT}\n")
    Server(("0.0.0.0", PORT), CanaryHandler).serve_forever()
