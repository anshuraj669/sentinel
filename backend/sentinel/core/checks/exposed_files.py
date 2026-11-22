"""Probe for sensitive files accidentally left reachable on the web server."""
from __future__ import annotations

import asyncio
import json
import re
import secrets
from dataclasses import dataclass
from typing import Callable

import httpx

from ..context import ScanContext
from ..models import Finding, Severity, make_finding
from .base import Check

# How much of each response body to inspect.
_MAX_BODY = 4000


def _regex(pattern: str, flags: int = 0) -> Callable[[httpx.Response], bool]:
    rx = re.compile(pattern, flags)
    return lambda resp: bool(rx.search((resp.text or "")[:_MAX_BODY]))


def _magic(prefix: bytes) -> Callable[[httpx.Response], bool]:
    return lambda resp: resp.content[: len(prefix)] == prefix


def _json_document(resp: httpx.Response) -> bool:
    try:
        return isinstance(json.loads(resp.text), (dict, list))
    except (ValueError, UnicodeDecodeError):
        return False


@dataclass(frozen=True)
class _Target:
    severity: Severity
    description: str
    # Confirms the body is the real file. A bare "200 OK" proves nothing:
    # single-page apps and catch-all routes answer 200 for every path.
    looks_real: Callable[[httpx.Response], bool]
    # Whether the real file is itself an HTML page (phpinfo, server-status).
    # For everything else an HTML body means "this is the site's fallback page".
    html_ok: bool = False


_TARGETS: dict[str, _Target] = {
    "/.env": _Target(
        Severity.CRITICAL, "environment / secrets file",
        _regex(r"(?m)^[ \t]*(?:export[ \t]+)?[A-Za-z_][A-Za-z0-9_]*[ \t]*="),
    ),
    "/.git/config": _Target(
        Severity.HIGH, "Git repository config", _regex(r"(?m)^\s*\[core\]"),
    ),
    "/.git/HEAD": _Target(
        Severity.HIGH, "Git repository data",
        _regex(r"\A\s*(?:ref: refs/|[0-9a-f]{40}\s*\Z)"),
    ),
    "/.svn/entries": _Target(
        Severity.MEDIUM, "Subversion metadata",
        _regex(r"\A\s*(?:\d+\s*(?:\n|\Z)|<\?xml[^>]*>\s*<wc-entries)"),
    ),
    "/wp-config.php.bak": _Target(
        Severity.CRITICAL, "WordPress config backup",
        _regex(r"define\(\s*['\"]DB_(?:PASSWORD|NAME|USER)['\"]"),
    ),
    "/config.php.bak": _Target(
        Severity.CRITICAL, "config backup", _regex(r"<\?php"),
    ),
    "/config.json": _Target(
        Severity.MEDIUM, "configuration file", _json_document,
    ),
    "/backup.zip": _Target(
        Severity.HIGH, "site backup archive", _magic(b"PK\x03\x04"),
    ),
    "/backup.sql": _Target(
        Severity.CRITICAL, "database dump",
        _regex(r"(?i)\b(?:INSERT INTO|CREATE TABLE)\b"),
    ),
    "/database.sql": _Target(
        Severity.CRITICAL, "database dump",
        _regex(r"(?i)\b(?:INSERT INTO|CREATE TABLE)\b"),
    ),
    "/dump.sql": _Target(
        Severity.CRITICAL, "database dump",
        _regex(r"(?i)\b(?:INSERT INTO|CREATE TABLE)\b"),
    ),
    "/.DS_Store": _Target(
        Severity.LOW, "macOS folder metadata", _magic(b"\x00\x00\x00\x01Bud1"),
    ),
    "/phpinfo.php": _Target(
        Severity.MEDIUM, "PHP debug page", _regex(r"PHP Version \d"), html_ok=True,
    ),
    "/.htpasswd": _Target(
        Severity.HIGH, "password file",
        # user:hash in one of the formats htpasswd actually writes
        # (apr1-MD5, bcrypt, SHA1, crypt).
        _regex(
            r"(?m)^[^:\s<>\"']+:(?:\$apr1\$|\$2[aby]\$|\{SHA\}|[A-Za-z0-9./]{13}\s*$)"
        ),
    ),
    "/.aws/credentials": _Target(
        Severity.CRITICAL, "AWS credentials",
        _regex(r"(?i)^\s*aws_access_key_id\s*=", re.MULTILINE),
    ),
    "/server-status": _Target(
        Severity.MEDIUM, "Apache server status page",
        _regex(r"Apache Server Status"), html_ok=True,
    ),
}


def _is_html(resp: httpx.Response) -> bool:
    if "text/html" in resp.headers.get("content-type", "").lower():
        return True
    head = (resp.text or "")[:_MAX_BODY].lstrip().lower()
    return head.startswith(("<!doctype html", "<html")) or "<html" in head


def _same_page(a: httpx.Response, b: httpx.Response) -> bool:
    """True when two responses are the same catch-all page."""
    return a.content[:_MAX_BODY] == b.content[:_MAX_BODY]


class ExposedFilesCheck(Check):
    id = "exposed-files"
    name = "Exposed sensitive files"
    category = "Exposure"
    needs_home = False

    async def run(self, ctx: ScanContext) -> list[Finding]:
        sem = asyncio.Semaphore(8)

        async def probe(path: str):
            async with sem:
                return path, await ctx.fetch(path, timeout=8.0)

        # A path that cannot exist: if the server answers it with 200, every
        # probe that returns the same body is that fallback page, not a file.
        canary = f"/sentinel-{secrets.token_hex(8)}.txt"
        results = await asyncio.gather(probe(canary), *(probe(p) for p in _TARGETS))
        fallback = results[0][1]
        if fallback is not None and fallback.status_code != 200:
            fallback = None

        findings: list[Finding] = []
        for path, resp in results[1:]:
            if resp is None or resp.status_code != 200:
                continue
            target = _TARGETS[path]
            if fallback is not None and _same_page(resp, fallback):
                continue
            if not target.html_ok and _is_html(resp):
                continue
            if not target.looks_real(resp):
                continue

            findings.append(
                make_finding(
                    check=self.id,
                    title=f"Publicly accessible {target.description} ({path})",
                    severity=target.severity,
                    category=self.category,
                    what_it_means=(
                        "A file that should be private is downloadable by anyone on "
                        "the internet. Files like this often contain passwords, "
                        "database contents, or your source code — a direct path to a "
                        "full breach."
                    ),
                    recommendation=(
                        f"Remove `{path}` from the web server immediately, then rotate "
                        "any passwords or keys it may contain. Block dot-files and "
                        "backup/SQL files at the web-server or CDN level so this can't "
                        "recur."
                    ),
                    location=ctx.base_url + path,
                    evidence=f"HTTP 200 at {ctx.base_url + path}",
                )
            )

        return findings
