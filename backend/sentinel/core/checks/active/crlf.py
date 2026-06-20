"""CRLF / HTTP response-header injection detection (read-only)."""
from __future__ import annotations

from ...context import ScanContext
from ...injection import InjectionPoint
from ...models import Finding, Severity, make_finding
from ..base import Check
from .util import dedup_points

_MARKER = "sntnl-crlf"
_PAYLOADS = [
    f"%0d%0aX-{_MARKER}:1",
    f"%0aX-{_MARKER}:1",
    f"\r\nX-{_MARKER}:1",
    f"%E5%98%8A%E5%98%8DX-{_MARKER}:1",  # unicode newline bypass
]


class CRLFCheck(Check):
    id = "crlf"
    name = "HTTP header (CRLF) injection"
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
            resp = await ctx.send(point, payload, follow_redirects=False)
            if resp is None:
                continue
            # Did our injected header make it into the real response headers?
            if f"x-{_MARKER}" in {k.lower() for k in resp.headers}:
                where = "form field" if point.where == "form" else "URL parameter"
                return make_finding(
                    check=self.id,
                    title=f"HTTP response header injection (CRLF) via '{point.param}'",
                    severity=Severity.MEDIUM,
                    category=self.category,
                    what_it_means=(
                        "This field's value is copied into the server's response "
                        "headers without stripping newline characters. Attackers can "
                        "inject their own headers — poisoning caches, setting rogue "
                        "cookies, or splitting responses."
                    ),
                    recommendation=(
                        "Strip or reject carriage-return and newline characters "
                        "(\\r, \\n and their encoded forms) from any value placed into "
                        "a response header, redirect Location, or cookie."
                    ),
                    location=f"{point.method} {point.url} (param: {point.param})",
                    evidence=f"`{payload}` added header X-{_MARKER} to the response.",
                    references=["https://owasp.org/www-community/attacks/HTTP_Response_Splitting"],
                )
        return None
