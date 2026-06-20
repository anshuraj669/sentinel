"""Safe, non-destructive test for open-redirect parameters."""
from __future__ import annotations

from urllib.parse import urlencode, urlparse

from ..context import ScanContext
from ..models import Finding, Severity, make_finding
from .base import Check

_PARAMS = ["next", "url", "redirect", "redirect_uri", "return", "returnUrl", "dest", "continue"]
_CANARY_HOST = "sentinel-redirect-probe.example"
_CANARY = f"https://{_CANARY_HOST}/"


class OpenRedirectCheck(Check):
    id = "open-redirect"
    name = "Open redirect"
    category = "Hardening"
    needs_home = False

    async def run(self, ctx: ScanContext) -> list[Finding]:
        base = ctx.final_url.split("?", 1)[0]
        findings: list[Finding] = []

        for param in _PARAMS:
            test_url = f"{base}?{urlencode({param: _CANARY})}"
            try:
                resp = await ctx.client.get(
                    test_url, follow_redirects=False, timeout=8.0
                )
            except Exception:
                continue
            if not resp.is_redirect:
                continue
            location = resp.headers.get("location", "")
            target_host = urlparse(location).hostname or ""
            if target_host == _CANARY_HOST:
                findings.append(
                    make_finding(
                        check=self.id,
                        title=f"Open redirect via '{param}' parameter",
                        severity=Severity.MEDIUM,
                        category=self.category,
                        what_it_means=(
                            "Your site can be made to forward visitors to any external "
                            "website. Scammers abuse this in phishing emails: the link "
                            "starts with your trusted domain but lands on their fake "
                            "page."
                        ),
                        recommendation=(
                            f"Don't redirect to whatever the `{param}` parameter says. "
                            "Only allow redirects to a known allow-list of paths on "
                            "your own domain."
                        ),
                        location=test_url,
                        evidence=f"Redirected to {location!r} (attacker-controlled host).",
                    )
                )
                break  # one example is enough

        return findings
