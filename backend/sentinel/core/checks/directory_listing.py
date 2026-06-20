"""Detect web-server directory listing (auto-index) being left enabled."""
from __future__ import annotations

import asyncio

from ..context import ScanContext
from ..models import Finding, Severity, make_finding
from .base import Check

_DIRS = ["/uploads/", "/files/", "/images/", "/assets/", "/backup/", "/static/", "/media/"]
_SIGNATURES = ("Index of /", "<title>Directory listing for", "Parent Directory")


class DirectoryListingCheck(Check):
    id = "directory-listing"
    name = "Directory listing"
    category = "Exposure"
    needs_home = False

    async def run(self, ctx: ScanContext) -> list[Finding]:
        sem = asyncio.Semaphore(6)

        async def probe(path: str):
            async with sem:
                return path, await ctx.fetch(path, timeout=8.0)

        results = await asyncio.gather(*(probe(d) for d in _DIRS))
        findings: list[Finding] = []

        for path, resp in results:
            if resp is None or resp.status_code != 200:
                continue
            body = (resp.text or "")[:3000]
            if any(sig in body for sig in _SIGNATURES):
                findings.append(
                    make_finding(
                        check=self.id,
                        title=f"Directory contents are publicly browsable ({path})",
                        severity=Severity.MEDIUM,
                        category=self.category,
                        what_it_means=(
                            "Anyone can see a full file listing of this folder, like an "
                            "open filing cabinet. Attackers use this to find backups, "
                            "uploads and other files you didn't mean to share."
                        ),
                        recommendation=(
                            "Turn off automatic directory listing on your web server "
                            "(`Options -Indexes` in Apache, `autoindex off;` in nginx) "
                            "or add an index file to the folder."
                        ),
                        location=ctx.base_url + path,
                        evidence=f"Directory index served at {ctx.base_url + path}",
                    )
                )
        return findings
