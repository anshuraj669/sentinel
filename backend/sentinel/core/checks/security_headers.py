"""Check for missing or weak HTTP security headers and version disclosure."""
from __future__ import annotations

import re

from ..context import ScanContext
from ..models import Finding, Severity, make_finding
from .base import Check

# header -> (severity, friendly name, plain meaning, fix)
_EXPECTED = {
    "content-security-policy": (
        Severity.MEDIUM,
        "Content Security Policy (CSP)",
        "Without this, if an attacker manages to inject a script into a page "
        "(cross-site scripting), the browser has nothing stopping it from running "
        "and stealing customer data.",
        "Add a `Content-Security-Policy` header. Start in report-only mode "
        "(`Content-Security-Policy-Report-Only`) with a policy like "
        "`default-src 'self'` and tighten it until your site works.",
    ),
    "strict-transport-security": (
        Severity.MEDIUM,
        "HTTP Strict Transport Security (HSTS)",
        "Tells browsers to always use the secure (https) version of your site. "
        "Without it, a visitor on public Wi-Fi could be tricked onto an insecure "
        "copy of your site.",
        "Add `Strict-Transport-Security: max-age=31536000; includeSubDomains` "
        "once you are sure the whole site works over https.",
    ),
    "x-content-type-options": (
        Severity.LOW,
        "X-Content-Type-Options",
        "Stops browsers from 'guessing' file types, which can turn a harmless "
        "upload into an executable script.",
        "Add the header `X-Content-Type-Options: nosniff`.",
    ),
    "x-frame-options": (
        Severity.MEDIUM,
        "Clickjacking protection",
        "Without this an attacker can load your site invisibly inside their own "
        "page and trick your users into clicking things they didn't mean to "
        "(clickjacking).",
        "Add `X-Frame-Options: SAMEORIGIN`, or a CSP `frame-ancestors 'self'` "
        "directive.",
    ),
    "referrer-policy": (
        Severity.LOW,
        "Referrer-Policy",
        "Controls how much address information is shared when users click links "
        "away from your site, which can leak private URLs.",
        "Add `Referrer-Policy: strict-origin-when-cross-origin`.",
    ),
    "permissions-policy": (
        Severity.LOW,
        "Permissions-Policy",
        "Limits which device features (camera, microphone, location) pages on "
        "your site are allowed to request.",
        "Add a `Permissions-Policy` header disabling features you don't use, "
        "e.g. `geolocation=(), camera=(), microphone=()`.",
    ),
}

_VERSION_RE = re.compile(r"\d+\.\d+")


class SecurityHeadersCheck(Check):
    id = "security-headers"
    name = "Security headers"
    category = "Hardening"

    async def run(self, ctx: ScanContext) -> list[Finding]:
        resp = ctx.home_response
        if resp is None:
            return []
        findings: list[Finding] = []
        headers = {k.lower(): v for k, v in resp.headers.items()}

        for key, (sev, friendly, meaning, fix) in _EXPECTED.items():
            if key == "strict-transport-security" and not ctx.is_https:
                continue
            # X-Frame-Options is satisfied by a CSP frame-ancestors directive.
            if key == "x-frame-options" and "frame-ancestors" in headers.get(
                "content-security-policy", ""
            ):
                continue
            if key not in headers:
                findings.append(
                    make_finding(
                        check=self.id,
                        title=f"Missing {friendly}",
                        severity=sev,
                        category=self.category,
                        what_it_means=meaning,
                        recommendation=fix,
                        location=ctx.final_url,
                        evidence=f"Response is missing the `{key}` header.",
                        references=[
                            "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers"
                        ],
                    )
                )

        # Version disclosure via Server / X-Powered-By.
        for hdr in ("server", "x-powered-by", "x-aspnet-version", "x-generator"):
            val = headers.get(hdr)
            if val and _VERSION_RE.search(val):
                findings.append(
                    make_finding(
                        check=self.id,
                        title="Software version exposed in headers",
                        severity=Severity.LOW,
                        category="Information disclosure",
                        what_it_means=(
                            "Your server is publicly announcing exactly which "
                            "software and version it runs. Attackers use this to "
                            "look up known exploits for that specific version."
                        ),
                        recommendation=(
                            f"Hide or genericise the `{hdr}` header. Most servers and "
                            "frameworks have a setting to suppress version numbers "
                            "(e.g. `server_tokens off;` in nginx, "
                            "`ServerTokens Prod` in Apache)."
                        ),
                        location=ctx.final_url,
                        evidence=f"{hdr}: {val}",
                    )
                )

        return findings
