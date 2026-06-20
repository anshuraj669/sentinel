"""Tests for deep-scan domain-ownership verification.

A local fixture server serves the well-known token file. We confirm the check
passes only when the exact token is served, and fails otherwise.
"""
import asyncio
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import httpx
import pytest

from sentinel.core import ownership
from sentinel.core.ownership import (
    confirm_dns_ownership,
    confirm_ownership,
    dns_record,
    verify_domain,
    verify_path,
)

TOKEN = "tok_abc123DEF456ghi789"


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):  # silence test server logging
        pass

    def do_GET(self):
        if self.path == verify_path(TOKEN):
            body = TOKEN.encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(404)
            self.end_headers()


@pytest.fixture
def server():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


def test_confirm_ownership_passes_when_token_served(server):
    async def go():
        async with httpx.AsyncClient(follow_redirects=True) as c:
            return await confirm_ownership(c, server, TOKEN)

    assert asyncio.run(go()) is True


def test_confirm_ownership_fails_for_wrong_token(server):
    async def go():
        async with httpx.AsyncClient() as c:
            return await confirm_ownership(c, server, "tok_wrongtoken0000000")

    assert asyncio.run(go()) is False


def test_confirm_ownership_rejects_malformed_token(server):
    async def go():
        async with httpx.AsyncClient() as c:
            # path traversal / too short -> rejected before any request
            return await confirm_ownership(c, server, "../../etc/passwd")

    assert asyncio.run(go()) is False


def test_verify_domain_reports_file_method(server):
    assert asyncio.run(verify_domain(server, TOKEN, allow_private=True)) == "file"
    assert asyncio.run(verify_domain(server, "tok_absent00000000000", allow_private=True)) is None


def test_confirm_dns_ownership_matches_txt_record(monkeypatch):
    async def fake_txt(host):
        return ["v=spf1 -all", dns_record(TOKEN)]

    monkeypatch.setattr(ownership, "_resolve_txt", fake_txt)
    assert asyncio.run(confirm_dns_ownership("example.com", TOKEN)) is True
    assert asyncio.run(confirm_dns_ownership("example.com", "tok_other00000000000")) is False


def test_confirm_dns_ownership_handles_lookup_failure(monkeypatch):
    async def boom(host):
        raise RuntimeError("NXDOMAIN")

    monkeypatch.setattr(ownership, "_resolve_txt", boom)
    assert asyncio.run(confirm_dns_ownership("nope.invalid", TOKEN)) is False
