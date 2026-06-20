"""Probe for sensitive files accidentally left reachable on the web server."""
from __future__ import annotations

import asyncio

from ..context import ScanContext
from ..models import Finding, Severity, make_finding
from .base import Check

# path -> (severity, friendly description, signature substrings that confirm it
# is the real file and not a generic 200/SPA fallback page)
_TARGETS: dict[str, tuple[Severity, str, tuple[str, ...]]] = {
    "/.env": (Severity.CRITICAL, "environment / secrets file", ("=",)),
    "/.git/config": (Severity.HIGH, "Git repository config", ("[core]",)),
    "/.git/HEAD": (Severity.HIGH, "Git repository data", ("ref:",)),
    "/.svn/entries": (Severity.MEDIUM, "Subversion metadata", ("",)),
    "/wp-config.php.bak": (Severity.CRITICAL, "WordPress config backup", ("DB_PASSWORD", "define(")),
    "/config.php.bak": (Severity.CRITICAL, "config backup", ("password", "<?php")),
    "/config.json": (Severity.MEDIUM, "configuration file", ("{",)),
    "/backup.zip": (Severity.HIGH, "site backup archive", ("",)),
    "/backup.sql": (Severity.CRITICAL, "database dump", ("INSERT INTO", "CREATE TABLE")),
    "/database.sql": (Severity.CRITICAL, "database dump", ("INSERT INTO", "CREATE TABLE")),
    "/dump.sql": (Severity.CRITICAL, "database dump", ("INSERT INTO", "CREATE TABLE")),
    "/.DS_Store": (Severity.LOW, "macOS folder metadata", ("",)),
    "/phpinfo.php": (Severity.MEDIUM, "PHP debug page", ("phpinfo()", "PHP Version")),
    "/.htpasswd": (Severity.HIGH, "password file", (":",)),
    "/.aws/credentials": (Severity.CRITICAL, "AWS credentials", ("aws_access_key_id",)),
    "/server-status": (Severity.MEDIUM, "Apache server status page", ("Apache Server Status",)),
    "/.well-known/security.txt": (Severity.INFO, "security contact file", ("",)),
}

_BINARY_OK = {"/backup.zip", "/.DS_Store"}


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

        results = await asyncio.gather(*(probe(p) for p in _TARGETS))
        findings: list[Finding] = []

        for path, resp in results:
            if resp is None or resp.status_code != 200:
                continue
            sev, desc, signatures = _TARGETS[path]
            body = "" if path in _BINARY_OK else (resp.text or "")[:4000]

            # Confirm it's the real file, not a catch-all 200 page (SPAs return
            # index.html for everything). An empty signature means "any 200 counts".
            looks_like_html_fallback = "<html" in body.lower() and path not in _BINARY_OK
            confirmed = any(
                (sig == "" and not looks_like_html_fallback) or (sig and sig in body)
                for sig in signatures
            )
            if path in _BINARY_OK:
                ctype = resp.headers.get("content-type", "")
                confirmed = "text/html" not in ctype
            if not confirmed:
                continue

            if path == "/.well-known/security.txt":
                continue  # presence is good, not a finding

            findings.append(
                make_finding(
                    check=self.id,
                    title=f"Publicly accessible {desc} ({path})",
                    severity=sev,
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
