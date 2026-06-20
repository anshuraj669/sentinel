"""Integration test: deep scan against a deliberately vulnerable local app.

Spins up a tiny stdlib HTTP server with planted vulnerabilities and confirms the
active checks detect each one. scan() enforces an SSRF guard by default, so we
pass allow_private=True to deliberately point it at the local fixture server.
"""
import asyncio
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import pytest

from sentinel.core.scanner import scan

HOME = """<html><body>
<a href="/search?q=test">search</a>
<a href="/file?name=readme.txt">file</a>
<a href="/tpl?name=hello">template</a>
<a href="/ping?host=localhost">ping</a>
<a href="/go?next=/">go</a>
<form method="POST" action="/comment"><input name="text"><input type="submit"></form>
<script src="/static/jquery-1.12.4.min.js"></script>
</body></html>"""


class _Vuln(BaseHTTPRequestHandler):
    def log_message(self, *a):  # silence
        pass

    def _send(self, body, status=200, headers=None):
        self.send_response(status)
        self.send_header("Content-Type", "text/html")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body.encode())

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        q = parse_qs(parsed.query, keep_blank_values=True)

        if path == "/":
            return self._send(HOME)
        if path == "/search":
            val = q.get("q", [""])[0]
            if "'" in val:  # error-based SQLi
                return self._send("You have an error in your SQL syntax near '%s'" % val)
            return self._send(f"<html>Results for {val}</html>")  # reflected XSS
        if path == "/file":
            name = q.get("name", [""])[0]
            if "etc/passwd" in name:  # path traversal
                return self._send("root:x:0:0:root:/root:/bin/bash\n")
            return self._send(f"File: {name}")
        if path == "/tpl":
            name = q.get("name", [""])[0]
            if "73*73" in name:  # SSTI (server evaluates the expression)
                return self._send("<html>%d</html>" % (73 * 73))
            return self._send(f"Template: {name}")
        if path == "/ping":
            host = q.get("host", [""])[0]
            if "sleep 4" in host or "ping -c 4" in host:  # command injection
                time.sleep(4)
            return self._send("pong")
        if path == "/go":
            return self._send("", status=302, headers={"Location": q.get("next", ["/"])[0]})
        return self._send("not found", status=404)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        self.rfile.read(length)
        self._send("ok")  # /comment form has no CSRF token


@pytest.fixture(scope="module")
def server():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Vuln)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


def test_deep_scan_detects_planted_vulns(server):
    result = asyncio.run(scan(server, profile="deep", allow_private=True))
    found = {f.check for f in result.findings}

    assert result.profile == "deep"
    assert result.pages_scanned >= 4
    assert result.params_tested >= 4

    for expected in {"sqli", "xss-deep", "path-traversal", "ssti", "command-injection",
                     "csrf", "outdated-js"}:
        assert expected in found, f"deep scan missed {expected}; found={found}"

    # SQLi must be reported critical.
    sqli = [f for f in result.findings if f.check == "sqli"]
    assert sqli and sqli[0].severity.value == "critical"


def test_standard_scan_skips_active_checks(server):
    result = asyncio.run(scan(server, profile="standard", allow_private=True))
    found = {f.check for f in result.findings}
    # Active injection checks should not run without deep mode.
    assert "sqli" not in found
    assert "command-injection" not in found
    assert result.profile == "standard"
