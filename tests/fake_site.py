"""A small local web server that looks like a badly set-up WordPress site, for testing esc_check.sh."""
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit, parse_qs

HOME = (b'<!doctype html><html><head><meta name="generator" content="WordPress 6.0">'
        b'<link rel="stylesheet" href="/wp-content/themes/demo-theme/style.css">'
        b'<script src="/wp-content/plugins/demo-plugin/app.js"></script></head><body>Demo</body></html>')


class Site(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def send(self, code, body=b"", ctype="text/html", extra=None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("X-Powered-By", "PHP/7.4.3")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        q = parse_qs(u.query)
        if u.path == "/" and q.get("author") == ["1"]:
            # Built from the server's own address, never from the request.
            return self.send(301, extra={"Location": f"http://127.0.0.1:{self.server.server_port}/author/demoadmin/"})
        if u.path == "/":
            return self.send(200, HOME, extra={
                "Content-Security-Policy": "default-src 'self'; script-src 'self' 'unsafe-inline'",
                "X-XSS-Protection": "1; mode=block",
                "Set-Cookie": "sid=secretvalue123; Path=/"})
        if u.path == "/.well-known/security.txt":
            return self.send(200, b"Contact: mailto:security@example.com\nExpires: 2020-01-01T00:00:00Z\n", "text/plain")
        if u.path == "/readme.html":
            return self.send(200, b"<html>readme</html>")
        if u.path == "/wp-content/plugins/demo-plugin/readme.txt":
            return self.send(200, b"=== Demo ===\nStable tag: 1.2.3\n", "text/plain")
        if u.path == "/wp-login.php":
            return self.send(200, b'<form><input name="log"></form>')
        self.send(404, b"not found")

    def do_POST(self):
        if urlsplit(self.path).path == "/xmlrpc.php":
            return self.send(200, b"<?xml version='1.0'?><methodResponse><params><param><value><array><data>"
                                  b"<value><string>system.multicall</string></value></data></array></value></param></params></methodResponse>", "text/xml")
        self.send(404, b"not found")


srv = ThreadingHTTPServer(("127.0.0.1", 0), Site)
print(srv.server_port, flush=True)
srv.serve_forever()
