"""Deliberately vulnerable shop. Lab use only: /products?id= is injectable on purpose."""
import json
import sqlite3
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

db = sqlite3.connect(":memory:", check_same_thread=False)
db.executescript(
    "create table products(id integer, name text, price real);"
    "insert into products values(1,'Cotton',4.5),(2,'Linen',9.0),(3,'Wool',12.0);"
    "create table users(name text, secret text); insert into users values('lab','not-a-real-secret');"
)


class Shop(BaseHTTPRequestHandler):
    server_version = "LabShop/1.0"

    def reply(self, code, body, kind="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlparse(self.path)
        if url.path == "/updates/manifest.json":
            return self.reply(200, json.dumps({"version": "4.2.0", "update": False}), "application/json")
        if url.path == "/products":
            pid = parse_qs(url.query).get("id", ["1"])[0]
            try:
                rows = db.execute("select name, price from products where id=" + pid).fetchall()
            except sqlite3.Error as e:
                return self.reply(500, f"SQLite error: {e}")
            return self.reply(200, "<br>".join(f"{n}: {p}" for n, p in rows) or "none")
        return self.reply(200, "<h1>Lab shop</h1><a href='/products?id=1'>Cotton</a>")

    def log_message(self, *a):
        pass


ThreadingHTTPServer(("", 80), Shop).serve_forever()
