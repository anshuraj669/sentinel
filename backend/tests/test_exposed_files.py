"""Exposed-files check: real leaks are reported, catch-all 200 pages are not."""
import asyncio

import httpx

from sentinel.core.checks.exposed_files import ExposedFilesCheck
from sentinel.core.context import ScanContext
from sentinel.core.models import Severity

SPA_INDEX = (
    '<!doctype html><html><head><meta charset="utf-8">'
    '<meta name="viewport" content="width=device-width, initial-scale=1">'
    '<script type="module" src="https://cdn.example.com/app.js"></script>'
    "</head><body><div id=root></div></body></html>"
)


def _run(handler) -> list:
    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            ctx = ScanContext("https://site.test", client)
            return await ExposedFilesCheck().run(ctx)

    return asyncio.run(go())


def _paths(findings) -> set[str]:
    return {f.location.removeprefix("https://site.test") for f in findings}


def test_spa_fallback_is_not_reported():
    # A single-page app answers every path with the same index.html. Its
    # `charset=utf-8` and `https:` used to "confirm" /.env and /.htpasswd.
    def handler(request):
        return httpx.Response(200, text=SPA_INDEX, headers={"content-type": "text/html"})

    assert _run(handler) == []


def test_html_page_that_varies_per_path_is_not_reported():
    # Same idea, but the page echoes the path, so it doesn't match the canary.
    def handler(request):
        body = SPA_INDEX.replace("<div id=root>", f"<div id=root data-path={request.url.path}>")
        return httpx.Response(200, text=body, headers={"content-type": "text/html"})

    assert _run(handler) == []


def test_plain_text_catch_all_is_not_reported():
    # Not HTML, and it even contains "KEY=value" — but it's served for every
    # path, including the random canary, so it's not a real file.
    def handler(request):
        return httpx.Response(200, text="STATUS=ok\nuser:abcdefghijklm\n",
                              headers={"content-type": "text/plain"})

    assert _run(handler) == []


def test_real_exposed_files_are_reported():
    files = {
        "/.env": ("text/plain", b"APP_KEY=base64:abc\nDB_PASSWORD=hunter2\n"),
        "/.git/HEAD": ("text/plain", b"ref: refs/heads/main\n"),
        "/.htpasswd": ("text/plain", b"admin:$apr1$x8f2Kd0e$T5eZ1yQh0b3lU1o9Q0bXq/\n"),
        "/backup.zip": ("application/zip", b"PK\x03\x04" + b"\x00" * 20),
        "/phpinfo.php": ("text/html", b"<html><title>phpinfo()</title>PHP Version 8.2.1</html>"),
    }

    def handler(request):
        if request.url.path in files:
            ctype, body = files[request.url.path]
            return httpx.Response(200, content=body, headers={"content-type": ctype})
        return httpx.Response(404, text="Not Found")

    findings = _run(handler)
    assert _paths(findings) == set(files)
    env = next(f for f in findings if f.location.endswith("/.env"))
    assert env.severity == Severity.CRITICAL


def test_real_file_is_reported_even_when_site_has_a_catch_all():
    # SPA fallback for unknown paths, but /.env really is exposed.
    def handler(request):
        if request.url.path == "/.env":
            return httpx.Response(200, text="SECRET_KEY=abc123\n",
                                  headers={"content-type": "application/octet-stream"})
        return httpx.Response(200, text=SPA_INDEX, headers={"content-type": "text/html"})

    assert _paths(_run(handler)) == {"/.env"}


def test_html_error_page_with_signature_words_is_not_reported():
    # A friendly HTML 200 page that happens to mention the signature words.
    def handler(request):
        if request.url.path in ("/backup.sql", "/.aws/credentials", "/config.php.bak"):
            return httpx.Response(
                200,
                text="<html><body>Docs: use INSERT INTO ...; set aws_access_key_id = ...; "
                     "&lt;?php</body></html>",
                headers={"content-type": "text/html"},
            )
        return httpx.Response(404)

    assert _run(handler) == []
