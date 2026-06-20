"""Check that plain http:// upgrades to https://."""
from __future__ import annotations

from ..context import ScanContext
from ..models import Finding, Severity, make_finding
from .base import Check


class HTTPSRedirectCheck(Check):
    id = "https-redirect"
    name = "HTTPS redirect"
    category = "Encryption"
    needs_home = False

    async def run(self, ctx: ScanContext) -> list[Finding]:
        http_url = f"http://{ctx.host}"
        # Don't follow redirects here — we want to see whether the *first* hop
        # upgrades us to https.
        try:
            resp = await ctx.client.get(
                http_url, follow_redirects=False, timeout=10.0
            )
        except Exception:
            return []

        location = resp.headers.get("location", "")
        upgraded = resp.is_redirect and location.startswith("https://")

        # Some servers serve content directly over http with a 200.
        if resp.status_code == 200:
            return [
                make_finding(
                    check=self.id,
                    title="Site is served over insecure HTTP",
                    severity=Severity.HIGH,
                    category=self.category,
                    what_it_means=(
                        "Your site loads over an unencrypted connection. Anyone "
                        "between your visitor and your server (Wi-Fi, ISP) can read or "
                        "tamper with the page and anything typed into it."
                    ),
                    recommendation=(
                        "Force all traffic to https: redirect every http request to "
                        "the https version, then add an HSTS header."
                    ),
                    location=http_url,
                    evidence="http:// returned 200 instead of redirecting to https://.",
                )
            ]

        if resp.is_redirect and not upgraded:
            return [
                make_finding(
                    check=self.id,
                    title="HTTP does not redirect to the secure HTTPS site",
                    severity=Severity.MEDIUM,
                    category=self.category,
                    what_it_means=(
                        "Visiting the plain http version of your site doesn't send "
                        "people to the secure https version, leaving them on an "
                        "unencrypted connection."
                    ),
                    recommendation=(
                        "Configure a 301 redirect from http to https for your whole "
                        "site."
                    ),
                    location=http_url,
                    evidence=f"http:// redirected to {location!r} (not https).",
                )
            ]

        return []
