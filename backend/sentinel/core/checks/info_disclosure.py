"""Spot information leaking in the homepage HTML (stack traces, generator, etc.)."""
from __future__ import annotations

import re

from ..context import ScanContext
from ..models import Finding, Severity, make_finding
from .base import Check

_GENERATOR_RE = re.compile(
    r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)["\']', re.I
)
_STACK_TRACE_SIGNS = (
    "Traceback (most recent call last)",
    "Fatal error:",
    "Warning: ",
    "Exception in thread",
    "java.lang.",
    "at System.",
    "ORA-0",
    "You have an error in your SQL syntax",
    "Microsoft OLE DB Provider",
    "Whoops, looks like something went wrong",
)
_SECRET_COMMENT_RE = re.compile(
    r"<!--[^>]*?(password|passwd|api[_-]?key|secret|todo:?\s*remove)[^>]*?-->", re.I
)


class InfoDisclosureCheck(Check):
    id = "info-disclosure"
    name = "Information disclosure"
    category = "Information disclosure"

    async def run(self, ctx: ScanContext) -> list[Finding]:
        text = ctx.home_text or ""
        if not text:
            return []
        findings: list[Finding] = []

        m = _GENERATOR_RE.search(text)
        if m and re.search(r"\d", m.group(1)):
            findings.append(
                make_finding(
                    check=self.id,
                    title="Software/version exposed via page metadata",
                    severity=Severity.LOW,
                    category=self.category,
                    what_it_means=(
                        "Your pages advertise the exact platform and version that "
                        "built them. Attackers scan for sites running versions with "
                        "known vulnerabilities."
                    ),
                    recommendation=(
                        "Remove or empty the `<meta name=\"generator\">` tag. In "
                        "WordPress, for example, you can remove it with "
                        "`remove_action('wp_head', 'wp_generator');`."
                    ),
                    location=ctx.final_url,
                    evidence=f"generator: {m.group(1)}",
                )
            )

        for sign in _STACK_TRACE_SIGNS:
            if sign in text:
                findings.append(
                    make_finding(
                        check=self.id,
                        title="A detailed error/debug message is shown to visitors",
                        severity=Severity.MEDIUM,
                        category=self.category,
                        what_it_means=(
                            "Your site is leaking internal error details (and possibly "
                            "database queries or file paths). This hands attackers a "
                            "map of how your site is built."
                        ),
                        recommendation=(
                            "Turn off debug mode in production and show a friendly "
                            "generic error page instead. Log the technical details "
                            "privately on the server."
                        ),
                        location=ctx.final_url,
                        evidence=f"Found error signature: {sign!r}",
                    )
                )
                break

        if _SECRET_COMMENT_RE.search(text):
            findings.append(
                make_finding(
                    check=self.id,
                    title="Sensitive note left in the page's HTML comments",
                    severity=Severity.LOW,
                    category=self.category,
                    what_it_means=(
                        "There's an HTML comment that mentions passwords, keys or "
                        "internal to-do notes. Anyone can read these by viewing the "
                        "page source."
                    ),
                    recommendation=(
                        "Remove sensitive HTML comments from production pages and "
                        "rotate anything that was exposed."
                    ),
                    location=ctx.final_url,
                    evidence="An HTML comment references a secret/credential keyword.",
                )
            )

        return findings
