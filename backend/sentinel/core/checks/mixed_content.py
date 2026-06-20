"""Find insecure (http://) resources loaded on a secure (https) page."""
from __future__ import annotations

import re

from ..context import ScanContext
from ..models import Finding, Severity, make_finding
from .base import Check

# src/href to an http:// URL inside script/img/iframe/link/source tags.
_RESOURCE_RE = re.compile(
    r'<(?:script|img|iframe|source|link|audio|video)[^>]+'
    r'(?:src|href)=["\'](http://[^"\']+)["\']',
    re.I,
)
# Namespace/schema URLs aren't network loads — ignore them.
_IGNORE = ("http://www.w3.org", "http://schema.org", "http://purl.org", "http://ns.")


class MixedContentCheck(Check):
    id = "mixed-content"
    name = "Mixed content"
    category = "Encryption"

    async def run(self, ctx: ScanContext) -> list[Finding]:
        if not ctx.is_https or not ctx.home_text:
            return []
        urls = [
            u
            for u in _RESOURCE_RE.findall(ctx.home_text)
            if not any(u.startswith(p) for p in _IGNORE)
        ]
        if not urls:
            return []

        sample = sorted(set(urls))[:5]
        return [
            make_finding(
                check=self.id,
                title="Secure page loads insecure (http) content",
                severity=Severity.MEDIUM,
                category=self.category,
                what_it_means=(
                    "Your page is secure but pulls in scripts or images over an "
                    "unencrypted connection. Browsers may block these (breaking your "
                    "site) and attackers could swap them out, e.g. injecting malicious "
                    "scripts."
                ),
                recommendation=(
                    "Update these references to use https:// (or protocol-relative "
                    "URLs). Adding `upgrade-insecure-requests` to your CSP can help as "
                    "a stopgap."
                ),
                location=ctx.final_url,
                evidence="Insecure resources: " + ", ".join(sample)
                + (f" (+{len(urls) - len(sample)} more)" if len(urls) > len(sample) else ""),
            )
        ]
