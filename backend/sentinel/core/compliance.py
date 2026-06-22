"""Map findings to compliance frameworks (OWASP Top 10, PCI-DSS, CIS).

Auditors and customers don't think in terms of "missing CSP header" — they think
in terms of "OWASP A05" or "PCI-DSS requirement 6". Every finding is tagged
*after* a scan (so individual checks stay framework-agnostic) with the relevant
control references, keyed by the producing check's id or, for code-scan findings,
its category.

The tags are intentionally short, human-readable strings. They are advisory
cross-references, not a certification — a clean Sentinel scan does not by itself
make a site PCI compliant.
"""
from __future__ import annotations

from .models import Finding

# OWASP Top 10 2021 short labels, reused below.
_A01 = "OWASP A01:2021 Broken Access Control"
_A02 = "OWASP A02:2021 Cryptographic Failures"
_A03 = "OWASP A03:2021 Injection"
_A04 = "OWASP A04:2021 Insecure Design"
_A05 = "OWASP A05:2021 Security Misconfiguration"
_A06 = "OWASP A06:2021 Vulnerable & Outdated Components"
_A07 = "OWASP A07:2021 Identification & Authentication Failures"
_A08 = "OWASP A08:2021 Software & Data Integrity Failures"
_A09 = "OWASP A09:2021 Security Logging & Monitoring Failures"
_A10 = "OWASP A10:2021 Server-Side Request Forgery"

# check id -> compliance tags (web/network checks).
_BY_CHECK: dict[str, list[str]] = {
    "https-redirect": [_A02, "PCI-DSS 4.2.1", "CIS Control 3.10"],
    "tls": [_A02, "PCI-DSS 4.2.1", "CIS Control 3.10"],
    "mixed-content": [_A02, "PCI-DSS 4.2.1"],
    "security-headers": [_A05, "PCI-DSS 6.4.1", "CIS Control 4"],
    "cookies": [_A05, _A07, "PCI-DSS 6.4.1"],
    "cors": [_A05, "PCI-DSS 6.4.1"],
    "directory-listing": [_A05, "PCI-DSS 2.2.6"],
    "info-disclosure": [_A05, "PCI-DSS 2.2.6", "CIS Control 4"],
    "exposed-files": [_A05, "PCI-DSS 6.4.1", "CIS Control 3"],
    "open-redirect": [_A01, "PCI-DSS 6.2.4"],
    "csrf": [_A01, "PCI-DSS 6.2.4"],
    "path-traversal": [_A01, "PCI-DSS 6.2.4", "CIS Control 16"],
    "xss-reflection": [_A03, "PCI-DSS 6.2.4", "CIS Control 16"],
    "xss-deep": [_A03, "PCI-DSS 6.2.4", "CIS Control 16"],
    "sqli": [_A03, "PCI-DSS 6.2.4", "CIS Control 16"],
    "command-injection": [_A03, "PCI-DSS 6.2.4", "CIS Control 16"],
    "ssti": [_A03, "PCI-DSS 6.2.4", "CIS Control 16"],
    "crlf": [_A03, "PCI-DSS 6.2.4"],
    "malware": [_A08, "PCI-DSS 5.2", "CIS Control 10"],
    "outdated-js": [_A06, "PCI-DSS 6.3.3", "CIS Control 7"],
    "dns-email": [_A05, "CIS Control 9"],
    "subdomains": [_A05, "CIS Control 1 (Asset Inventory)"],
    "dependencies": [_A06, "PCI-DSS 6.3.3", "CIS Control 7"],
}

# code-scan / git-history finding category -> tags (fallback when the check id is
# prefixed, e.g. "code:py-sqli" or "git-history:aws-access-key").
_BY_CATEGORY: dict[str, list[str]] = {
    "Secrets": [_A02, "PCI-DSS 3.5 / 6.2.4", "CIS Control 16"],
    "Injection": [_A03, "PCI-DSS 6.2.4", "CIS Control 16"],
    "Cross-site scripting": [_A03, "PCI-DSS 6.2.4", "CIS Control 16"],
    "Deserialization": [_A08, "PCI-DSS 6.2.4"],
    "Insecure configuration": [_A05, "PCI-DSS 2.2", "CIS Control 4"],
    "Weak cryptography": [_A02, "PCI-DSS 4.2.1", "CIS Control 3.11"],
    "Vulnerable dependency": [_A06, "PCI-DSS 6.3.3", "CIS Control 7"],
}


def tags_for(check: str, category: str) -> list[str]:
    """Compliance tags for a finding, by check id then by category."""
    base = check.split(":", 1)[0] if ":" in check else check
    if check in _BY_CHECK:
        return list(_BY_CHECK[check])
    if base in _BY_CHECK:
        return list(_BY_CHECK[base])
    if category in _BY_CATEGORY:
        return list(_BY_CATEGORY[category])
    return []


def annotate(findings: list[Finding]) -> list[Finding]:
    """Fill in each finding's `compliance` tags in place (leaves preset ones)."""
    for f in findings:
        if not f.compliance:
            f.compliance = tags_for(f.check, f.category)
    return findings
