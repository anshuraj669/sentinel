"""Server-Side Template Injection detection via a safe arithmetic marker.

We inject a unique multiplication (e.g. 73*73) in several template syntaxes and
look for the computed product in the response. Pure arithmetic — no code exec.
"""
from __future__ import annotations

from ...context import ScanContext
from ...injection import InjectionPoint
from ...models import Finding, Severity, make_finding
from ..base import Check
from .util import dedup_points

# 73*73 = 5329, an uncommon number unlikely to appear by chance.
_A, _B = 73, 73
_PRODUCT = str(_A * _B)
_PAYLOADS = [
    f"{{{{{_A}*{_B}}}}}",       # Jinja2 / Twig / Nunjucks
    f"${{{_A}*{_B}}}",          # FreeMarker / JSP EL / Thymeleaf
    f"#{{{_A}*{_B}}}",          # Ruby / some EL
    f"<%= {_A}*{_B} %>",        # ERB / EJS
    f"@({_A}*{_B})",            # Razor
    f"*{{{_A}*{_B}}}",          # Thymeleaf
]


class SSTICheck(Check):
    id = "ssti"
    name = "Template injection (SSTI)"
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
            # The product appears but the literal expression does not => evaluated.
            if _PRODUCT in body and payload not in body:
                where = "form field" if point.where == "form" else "URL parameter"
                return make_finding(
                    check=self.id,
                    title=f"Server-side template injection in '{point.param}'",
                    severity=Severity.CRITICAL,
                    category=self.category,
                    what_it_means=(
                        "Your site is evaluating user input as part of a template. We "
                        "sent a small calculation and the server did the maths. "
                        "Attackers can escalate this to run arbitrary code on your "
                        "server."
                    ),
                    recommendation=(
                        "Never pass user input into the template engine as template "
                        "source. Treat it strictly as data passed to a pre-defined "
                        "template, and sandbox/disable dangerous template features."
                    ),
                    location=f"{point.method} {point.url} (param: {point.param})",
                    evidence=f"`{payload}` evaluated to {_PRODUCT} in the response.",
                    references=[
                        "https://portswigger.net/web-security/server-side-template-injection"
                    ],
                )
        return None
