"""Safe reflected-XSS probe: inject a benign marker and see if it comes back raw.

This never executes anything and never submits forms — it only adds a harmless
marker to a query parameter and checks whether the page echoes it without
encoding. A hit is reported as *potential* and flagged for manual confirmation.
"""
from __future__ import annotations

from urllib.parse import parse_qs, urlencode, urlparse, urlunparse

from ..context import ScanContext
from ..models import Finding, Severity, make_finding
from .base import Check

_MARKER = "sntnl9173"
# Distinctive but inert payload — the angle brackets/quotes let us tell whether
# the value was HTML-encoded on the way out.
_PAYLOAD = f'{_MARKER}"><x>'
_ENCODED_FORMS = ("&lt;x&gt;", "%3Cx%3E", "&#60;x&#62;", "\\u003cx")


class XSSReflectionCheck(Check):
    id = "xss-reflection"
    name = "Reflected input (possible XSS)"
    category = "Injection"
    needs_home = False

    async def run(self, ctx: ScanContext) -> list[Finding]:
        parsed = urlparse(ctx.final_url)
        existing = parse_qs(parsed.query)

        # Test existing params if present, otherwise a generic `q`.
        params = list(existing.keys()) or ["q"]
        findings: list[Finding] = []

        for param in params[:5]:
            query = {k: v[0] for k, v in existing.items()}
            query[param] = _PAYLOAD
            test_url = urlunparse(parsed._replace(query=urlencode(query)))
            resp = await ctx.fetch(test_url, timeout=8.0)
            if resp is None:
                continue
            ctype = resp.headers.get("content-type", "")
            if "html" not in ctype and ctype:
                continue
            body = resp.text or ""
            if _PAYLOAD in body:
                # Raw, unencoded reflection of < > " — the dangerous case.
                findings.append(
                    make_finding(
                        check=self.id,
                        title=f"User input is reflected unescaped (possible XSS via '{param}')",
                        severity=Severity.HIGH,
                        category=self.category,
                        what_it_means=(
                            "Text from the web address is shown back on the page "
                            "exactly as typed, including special characters. Attackers "
                            "can exploit this to run their own scripts in your "
                            "visitors' browsers (cross-site scripting) and steal "
                            "sessions or data."
                        ),
                        recommendation=(
                            "Always escape/encode user-supplied values before placing "
                            "them in HTML. Use your framework's built-in templating "
                            "(which auto-escapes) and add a Content-Security-Policy as "
                            "a second line of defence. Please confirm manually before "
                            "treating as exploitable."
                        ),
                        location=test_url,
                        evidence=f"Payload {_PAYLOAD!r} reflected verbatim in the HTML response.",
                    )
                )
                break  # one confirmed reflection is enough to flag

        return findings
