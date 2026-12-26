"""Harmless stand-in for a command server: answers check-ins and serves an inert file."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# An ELF header followed by padding. It has the magic bytes rules look for and cannot run.
TOOL = b"\x7fELF\x02\x01\x01" + b"\x00" * 9 + b"NASEEJ-LAB-HARMLESS" + b"\x00" * 4096


class C2(BaseHTTPRequestHandler):
    server_version = "nginx"
    sys_version = ""

    def do_GET(self):
        tool = self.path.startswith("/tools/")
        body = TOOL if tool else b"ok"
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream" if tool else "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


ThreadingHTTPServer(("", 8080), C2).serve_forever()
