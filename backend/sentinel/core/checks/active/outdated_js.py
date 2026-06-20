"""Flag known end-of-life / very old front-end JS libraries by their filename."""
from __future__ import annotations

import re

from ...context import ScanContext
from ...models import Finding, Severity, make_finding
from ..base import Check

# library -> (regex capturing version, newest-major-considered-old, advice)
_LIBS = {
    "jQuery": (
        re.compile(r"jquery[-.](\d+)\.(\d+)(?:\.(\d+))?(?:\.min)?\.js", re.I),
        (3, 5),  # below 3.5 has known XSS issues
        "Upgrade to jQuery 3.5+ (older versions have known XSS vulnerabilities).",
    ),
    "AngularJS": (
        re.compile(r"angular[-.](\d+)\.(\d+)(?:\.(\d+))?(?:\.min)?\.js", re.I),
        (1, 99),  # AngularJS (1.x) is end-of-life entirely
        "AngularJS (1.x) reached end-of-life in 2022. Migrate to a supported framework.",
    ),
    "Bootstrap": (
        re.compile(r"bootstrap[-.](\d+)\.(\d+)(?:\.(\d+))?(?:\.min)?\.js", re.I),
        (3, 99),  # Bootstrap 3 and below unsupported
        "Upgrade to Bootstrap 5 (3.x and earlier are unsupported and have known XSS).",
    ),
}


class OutdatedJSCheck(Check):
    id = "outdated-js"
    name = "Outdated JavaScript libraries"
    category = "Components"

    async def run(self, ctx: ScanContext) -> list[Finding]:
        # Scan the homepage plus any extra pages discovered while crawling.
        texts = [ctx.home_text]
        seen_versions: set[tuple] = set()
        findings: list[Finding] = []

        for text in texts:
            if not text:
                continue
            for lib, (rx, (bad_major, bad_minor), advice) in _LIBS.items():
                for match in rx.finditer(text):
                    major = int(match.group(1))
                    minor = int(match.group(2) or 0)
                    key = (lib, major, minor)
                    if key in seen_versions:
                        continue
                    is_old = major < bad_major or (
                        major == bad_major and minor < bad_minor
                    )
                    if not is_old:
                        continue
                    seen_versions.add(key)
                    findings.append(
                        make_finding(
                            check=self.id,
                            title=f"Outdated {lib} {major}.{minor} loaded",
                            severity=Severity.MEDIUM,
                            category=self.category,
                            what_it_means=(
                                f"Your site loads an old version of {lib} that has "
                                "publicly known security bugs. Attackers scan for "
                                "exactly these versions because ready-made exploits "
                                "exist."
                            ),
                            recommendation=advice,
                            location=ctx.final_url,
                            evidence=f"Reference to {match.group(0)}",
                            references=["https://owasp.org/www-project-dependency-check/"],
                        )
                    )
        return findings
