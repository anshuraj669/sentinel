"""Path traversal / local file inclusion detection (read-only)."""
from __future__ import annotations

import re

from ...context import ScanContext
from ...injection import InjectionPoint
from ...models import Finding, Severity, make_finding
from ..base import Check
from .util import dedup_points

# Signatures of files an attacker would target to prove traversal.
_SIGNATURES = (
    re.compile(r"root:.*:0:0:", re.I),  # /etc/passwd
    re.compile(r"\[boot loader\]|\[fonts\]", re.I),  # win.ini
    re.compile(r"<\?php|DB_PASSWORD", re.I),  # leaked source/config
)
_PAYLOADS = [
    "../../../../../../etc/passwd",
    "....//....//....//....//etc/passwd",
    "..%2f..%2f..%2f..%2f..%2fetc%2fpasswd",
    "/etc/passwd",
    "..\\..\\..\\..\\windows\\win.ini",
    "....\\\\....\\\\windows\\win.ini",
]


class PathTraversalCheck(Check):
    id = "path-traversal"
    name = "Path traversal / file inclusion"
    category = "Injection"
    needs_home = False

    async def run(self, ctx: ScanContext) -> list[Finding]:
        if not ctx.injection_points:
            return []
        findings: list[Finding] = []
        for point in dedup_points(ctx.injection_points, ctx.config.max_injection_points):
            finding = await self._test(ctx, point)
            if finding:
                findings.append(finding)
        return findings

    async def _test(self, ctx: ScanContext, point: InjectionPoint) -> Finding | None:
        for payload in _PAYLOADS:
            resp = await ctx.send(point, payload)
            if resp is None:
                continue
            body = resp.text or ""
            for sig in _SIGNATURES:
                m = sig.search(body)
                if m:
                    where = "form field" if point.where == "form" else "URL parameter"
                    return make_finding(
                        check=self.id,
                        title=f"Path traversal / file disclosure via '{point.param}'",
                        severity=Severity.HIGH,
                        category=self.category,
                        what_it_means=(
                            "By putting '../' sequences in this field, an attacker can "
                            "make your site read files outside the intended folder — "
                            "system files, source code, or configuration containing "
                            "passwords and keys."
                        ),
                        recommendation=(
                            "Don't build file paths from user input. Map requests to a "
                            "fixed allow-list of files, reject any input containing path "
                            "separators or '..', and resolve/normalise the final path to "
                            "confirm it stays inside the intended directory."
                        ),
                        location=f"{point.method} {point.url} (param: {point.param})",
                        evidence=f"`{payload}` returned file contents: …{m.group(0)[:40]}…",
                        references=[
                            "https://owasp.org/www-community/attacks/Path_Traversal"
                        ],
                    )
        return None
