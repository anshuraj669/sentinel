"""Deep reflected-XSS testing across all discovered injection points.

Sends several inert marker payloads and checks whether the special characters
survive unescaped in the HTML response (the precondition for XSS). Nothing is
executed; hits are reported as findings with the exact reflected payload.
"""
from __future__ import annotations

import re

from ...context import ScanContext
from ...injection import InjectionPoint
from ...models import Finding, Severity, make_finding
from ..base import Check
from .util import dedup_points

_MARKER = "sntnlx9"
# Payloads probing different contexts: raw HTML, attribute, and JS string.
_PAYLOADS = [
    f'{_MARKER}"><svg/onload=1>',
    f"{_MARKER}'><img src=x onerror=1>",
    f"{_MARKER}</script><script>1</script>",
]
# If the dangerous characters come back encoded, it's safe — these are the
# encoded forms we expect to see when the app is doing the right thing.
_ENCODED = ("&lt;", "&gt;", "&quot;", "&#x27;", "&#39;", "%3c", "\\u003c")


class XSSDeepCheck(Check):
    id = "xss-deep"
    name = "Cross-site scripting (deep)"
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
            ctype = resp.headers.get("content-type", "")
            if ctype and "html" not in ctype:
                continue
            body = resp.text or ""
            if payload in body:
                # Raw, unescaped reflection of the angle brackets/quotes.
                where = "form field" if point.where == "form" else "URL parameter"
                snippet = self._context(body, payload)
                return make_finding(
                    check=self.id,
                    title=f"Reflected XSS in {where} '{point.param}'",
                    severity=Severity.HIGH,
                    category=self.category,
                    what_it_means=(
                        "Whatever a visitor puts in this field is written straight "
                        "into the page without being made safe. An attacker can craft "
                        "a link that runs their JavaScript in your customers' "
                        "browsers — stealing logins, payment details, or defacing the "
                        "page."
                    ),
                    recommendation=(
                        "Escape all user input for the exact place it appears (HTML "
                        "body, attribute, or JavaScript). Use your framework's "
                        "auto-escaping templates instead of building HTML by hand, and "
                        "add a Content-Security-Policy as a backstop."
                    ),
                    location=f"{point.method} {point.url} (param: {point.param})",
                    evidence=f"Payload reflected unescaped: …{snippet}…",
                    references=["https://owasp.org/www-community/attacks/xss/"],
                )
        return None

    @staticmethod
    def _context(body: str, payload: str) -> str:
        idx = body.find(payload)
        return re.sub(r"\s+", " ", body[max(0, idx - 25): idx + len(payload) + 15]).strip()
