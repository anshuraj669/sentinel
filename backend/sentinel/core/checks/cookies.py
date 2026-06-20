"""Check Set-Cookie flags (Secure, HttpOnly, SameSite)."""
from __future__ import annotations

from ..context import ScanContext
from ..models import Finding, Severity, make_finding
from .base import Check


def _parse_cookie(raw: str) -> tuple[str, dict[str, str]]:
    parts = [p.strip() for p in raw.split(";")]
    name = parts[0].split("=", 1)[0].strip() if parts and "=" in parts[0] else parts[0]
    attrs: dict[str, str] = {}
    for p in parts[1:]:
        if "=" in p:
            k, v = p.split("=", 1)
            attrs[k.strip().lower()] = v.strip()
        else:
            attrs[p.lower()] = ""
    return name, attrs


class CookieSecurityCheck(Check):
    id = "cookies"
    name = "Cookie security"
    category = "Hardening"

    async def run(self, ctx: ScanContext) -> list[Finding]:
        resp = ctx.home_response
        if resp is None:
            return []
        raw_cookies = resp.headers.get_list("set-cookie")
        findings: list[Finding] = []

        for raw in raw_cookies:
            name, attrs = _parse_cookie(raw)
            problems = []
            if ctx.is_https and "secure" not in attrs:
                problems.append("missing `Secure`")
            if "httponly" not in attrs:
                problems.append("missing `HttpOnly`")
            if "samesite" not in attrs:
                problems.append("missing `SameSite`")

            if problems:
                findings.append(
                    make_finding(
                        check=self.id,
                        title=f"Cookie '{name}' is missing protection flags",
                        severity=Severity.MEDIUM
                        if "missing `HttpOnly`" in problems
                        else Severity.LOW,
                        category=self.category,
                        what_it_means=(
                            "Cookies often hold login sessions. Without these flags, "
                            "a stolen cookie can let an attacker impersonate a logged-in "
                            "user, or be sent over an insecure connection."
                        ),
                        recommendation=(
                            "When your app sets cookies, add the `Secure`, `HttpOnly` "
                            "and `SameSite=Lax` (or `Strict`) attributes. Most web "
                            "frameworks have a one-line setting for this."
                        ),
                        location=ctx.final_url,
                        evidence=f"Set-Cookie {name}: {', '.join(problems)}.",
                    )
                )
        return findings
