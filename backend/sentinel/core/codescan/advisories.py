"""A small, bundled snapshot of well-known dependency advisories.

This lets the *offline* code scanner flag obviously-outdated, known-vulnerable
packages without any network call. It is deliberately a curated subset of
high-impact, widely-used packages — NOT a complete vulnerability database. For
exhaustive, always-current coverage, run a dedicated SCA tool (pip-audit, npm
audit, `osv-scanner`, Dependabot) against the same lockfiles; Sentinel points
you at the biggest, most common offenders.

Each advisory lists affected version *ranges* as ``(introduced, fixed)`` where
``introduced`` is inclusive and ``fixed`` is exclusive (either may be ``None``).
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from ..models import Severity


@dataclass(frozen=True)
class Advisory:
    ecosystem: str           # "PyPI" | "npm" | "Packagist"
    package: str             # normalised package name
    ranges: tuple[tuple[str | None, str | None], ...]  # (introduced, fixed)
    advisory_id: str         # CVE / GHSA id
    severity: Severity
    summary: str
    fixed_display: str       # human-friendly "upgrade to ≥ x"
    references: tuple[str, ...] = field(default_factory=tuple)


def _v(s: str | None) -> tuple[int, ...] | None:
    """Parse the leading numeric release of a version string into an int tuple."""
    if s is None:
        return None
    s = s.strip().lstrip("vV=")
    m = re.match(r"(\d+(?:\.\d+)*)", s)
    if not m:
        return None
    return tuple(int(x) for x in m.group(1).split("."))


def _cmp(a: tuple[int, ...], b: tuple[int, ...]) -> int:
    n = max(len(a), len(b))
    a = a + (0,) * (n - len(a))
    b = b + (0,) * (n - len(b))
    return (a > b) - (a < b)


def normalize_name(ecosystem: str, name: str) -> str:
    name = name.strip().lower()
    if ecosystem == "PyPI":
        name = re.sub(r"[-_.]+", "-", name)
    return name


def is_vulnerable(version: str, adv: Advisory) -> bool:
    v = _v(version)
    if v is None:
        return False
    for introduced, fixed in adv.ranges:
        lo, hi = _v(introduced), _v(fixed)
        if lo is not None and _cmp(v, lo) < 0:
            continue
        if hi is not None and _cmp(v, hi) >= 0:
            continue
        return True
    return False


# CVE/GHSA references kept short; upgrade targets reflect the first fixed release.
ADVISORIES: list[Advisory] = [
    # ---- PyPI -----------------------------------------------------------------
    Advisory("PyPI", "requests", ((None, "2.31.0"),), "CVE-2023-32681", Severity.MEDIUM,
             "requests leaks the Proxy-Authorization header on HTTPS redirects.",
             "requests ≥ 2.31.0"),
    Advisory("PyPI", "urllib3", (("2.0.0", "2.0.7"), (None, "1.26.18")), "CVE-2023-45803", Severity.MEDIUM,
             "urllib3 may leak the request body on cross-origin redirects.",
             "urllib3 ≥ 1.26.18 (or ≥ 2.0.7)"),
    Advisory("PyPI", "django", (("4.1", "4.1.10"), ("4.2", "4.2.3"), (None, "3.2.20")), "CVE-2023-36053", Severity.HIGH,
             "Django EmailValidator/URLValidator ReDoS denial of service.",
             "Django ≥ 3.2.20 / 4.1.10 / 4.2.3"),
    Advisory("PyPI", "flask", ((None, "2.2.5"),), "CVE-2023-30861", Severity.HIGH,
             "Flask may cache and serve one client's session cookie to another.",
             "Flask ≥ 2.2.5"),
    Advisory("PyPI", "werkzeug", ((None, "2.2.3"),), "CVE-2023-25577", Severity.HIGH,
             "Werkzeug multipart parsing lets an attacker exhaust server memory.",
             "Werkzeug ≥ 2.2.3"),
    Advisory("PyPI", "jinja2", ((None, "2.11.3"),), "CVE-2020-28493", Severity.MEDIUM,
             "Jinja2 urlize regular-expression denial of service (ReDoS).",
             "Jinja2 ≥ 2.11.3"),
    Advisory("PyPI", "pyyaml", ((None, "5.4"),), "CVE-2020-14343", Severity.CRITICAL,
             "PyYAML full_load allows arbitrary code execution on untrusted YAML.",
             "PyYAML ≥ 5.4"),
    Advisory("PyPI", "pillow", ((None, "10.0.1"),), "CVE-2023-4863", Severity.HIGH,
             "Pillow bundles a libwebp with a critical heap buffer overflow.",
             "Pillow ≥ 10.0.1"),
    Advisory("PyPI", "cryptography", ((None, "41.0.6"),), "CVE-2023-49083", Severity.MEDIUM,
             "cryptography NULL-pointer dereference loading malformed PKCS7.",
             "cryptography ≥ 41.0.6"),
    # ---- npm ------------------------------------------------------------------
    Advisory("npm", "lodash", ((None, "4.17.21"),), "CVE-2021-23337", Severity.HIGH,
             "lodash command injection via template / prototype pollution.",
             "lodash ≥ 4.17.21"),
    Advisory("npm", "minimist", ((None, "1.2.6"),), "CVE-2021-44906", Severity.HIGH,
             "minimist prototype pollution.",
             "minimist ≥ 1.2.6"),
    Advisory("npm", "axios", ((None, "1.6.0"),), "CVE-2023-45857", Severity.MEDIUM,
             "axios leaks the XSRF-TOKEN to third-party hosts via redirects.",
             "axios ≥ 1.6.0"),
    Advisory("npm", "jquery", ((None, "3.5.0"),), "CVE-2020-11022", Severity.MEDIUM,
             "jQuery cross-site scripting (XSS) via crafted HTML from untrusted sources.",
             "jQuery ≥ 3.5.0"),
    Advisory("npm", "express", ((None, "4.19.2"),), "CVE-2024-29041", Severity.MEDIUM,
             "Express open redirect via malformed URLs in res.location/redirect.",
             "express ≥ 4.19.2"),
    Advisory("npm", "moment", ((None, "2.29.4"),), "CVE-2022-31129", Severity.HIGH,
             "moment.js ReDoS in string-to-date parsing.",
             "moment ≥ 2.29.4"),
    Advisory("npm", "semver", ((None, "7.5.2"),), "CVE-2022-25883", Severity.MEDIUM,
             "node-semver ReDoS in range parsing.",
             "semver ≥ 7.5.2"),
    Advisory("npm", "ws", (("8.0.0", "8.17.1"), (None, "7.5.10")), "CVE-2024-37890", Severity.HIGH,
             "ws denial of service via excessive HTTP headers in a request.",
             "ws ≥ 7.5.10 (or ≥ 8.17.1)"),
    Advisory("npm", "node-fetch", ((None, "2.6.7"),), "CVE-2022-0235", Severity.MEDIUM,
             "node-fetch leaks sensitive headers/cookies to a redirected host.",
             "node-fetch ≥ 2.6.7"),
    # ---- Packagist (Composer) -------------------------------------------------
    Advisory("Packagist", "guzzlehttp/guzzle", (("7.0.0", "7.4.5"), (None, "6.5.8")), "CVE-2022-31090", Severity.MEDIUM,
             "Guzzle leaks credentials/cookies across hosts on redirect.",
             "guzzlehttp/guzzle ≥ 6.5.8 (or ≥ 7.4.5)"),
    Advisory("Packagist", "guzzlehttp/psr7", (("2.0.0", "2.1.1"), (None, "1.8.4")), "CVE-2022-24775", Severity.MEDIUM,
             "guzzlehttp/psr7 improper header parsing.",
             "guzzlehttp/psr7 ≥ 1.8.4 (or ≥ 2.1.1)"),
    Advisory("Packagist", "symfony/http-kernel", ((None, "5.4.20"),), "CVE-2022-24894", Severity.MEDIUM,
             "Symfony HttpKernel may cache and disclose session/auth headers.",
             "symfony/http-kernel ≥ 5.4.20"),
    Advisory("Packagist", "laravel/framework", (("9.0.0", "9.52.16"), ("10.0.0", "10.11.0")), "CVE-2023-29197", Severity.MEDIUM,
             "Laravel response-handling vulnerability; upgrade to a patched release.",
             "laravel/framework ≥ 9.52.16 / 10.11.0"),
]
