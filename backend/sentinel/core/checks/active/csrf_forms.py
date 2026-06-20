"""Flag state-changing forms that have no anti-CSRF token (deep mode)."""
from __future__ import annotations

from ...context import ScanContext
from ...models import Finding, Severity, make_finding
from ..base import Check


class CSRFFormCheck(Check):
    id = "csrf"
    name = "Cross-site request forgery (CSRF)"
    category = "Hardening"
    needs_home = False

    async def run(self, ctx: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        reported: set[str] = set()

        for form in ctx.forms:
            # Only POST forms change state; GET forms are read-only by convention.
            if form.method != "POST":
                continue
            if form.has_csrf_token:
                continue
            if form.action in reported:
                continue
            reported.add(form.action)

            kind = "login/password form" if form.has_password else "data-submitting form"
            findings.append(
                make_finding(
                    check=self.id,
                    title=f"Form without CSRF protection ({kind})",
                    severity=Severity.MEDIUM if not form.has_password else Severity.HIGH,
                    category=self.category,
                    what_it_means=(
                        "This form changes data but has no anti-forgery token. A "
                        "malicious website can silently submit it on behalf of a "
                        "logged-in user — changing their password, placing orders, or "
                        "altering account settings without their knowledge."
                    ),
                    recommendation=(
                        "Add a per-session CSRF token to every state-changing form and "
                        "verify it on the server. Most frameworks provide this "
                        "out of the box (e.g. a hidden `_csrf` field). Also set "
                        "session cookies to `SameSite=Lax` or `Strict`."
                    ),
                    location=form.action,
                    evidence=f"POST form at {form.action} with no token field detected.",
                    references=["https://owasp.org/www-community/attacks/csrf"],
                )
            )
        return findings
