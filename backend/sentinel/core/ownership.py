"""Domain-ownership verification for deep (active) scans.

Deep mode actively attacks the target, so we require live proof that whoever
requested the scan controls the domain. The controller publishes a token file at
a well-known path; at scan time we fetch it and confirm the content matches.

Because an attacker cannot make a domain they don't control serve *their* token
at that path, a successful check proves control of that specific origin. This is
the same idea as Google Search Console's HTML-file verification.
"""
from __future__ import annotations

import re
from urllib.parse import urlparse

import dns.asyncresolver
import httpx

from .netguard import guard_request, host_is_blocked

WELL_KNOWN_PREFIX = "/.well-known/sentinel-verify-"
# The TXT record value the owner publishes on the domain (e.g. Google-SC style).
DNS_TXT_PREFIX = "sentinel-verify="
_DNS_TIMEOUT = 5.0
# Tokens are opaque, URL-safe, and bounded so they can't smuggle a path.
_TOKEN_RE = re.compile(r"^[A-Za-z0-9._-]{16,128}$")


class OwnershipUnverified(Exception):
    """Raised when a deep scan is requested without proof of domain control."""


def verify_path(token: str) -> str:
    """The well-known path the controller must serve the token at (file method)."""
    return f"{WELL_KNOWN_PREFIX}{token}.txt"


def dns_record(token: str) -> str:
    """The TXT record value the controller must publish (DNS method)."""
    return f"{DNS_TXT_PREFIX}{token}"


def token_is_well_formed(token: str | None) -> bool:
    return bool(token) and bool(_TOKEN_RE.match(token))


async def confirm_file_ownership(client: httpx.AsyncClient, base_url: str, token: str) -> bool:
    """True iff `base_url` serves `token` at its well-known path (file method).

    Uses the supplied (SSRF-guarded) client. Requires both a 200 response and an
    exact body match, so catch-all/SPA pages and custom 404s don't falsely pass.
    """
    if not token_is_well_formed(token):
        return False
    parsed = urlparse(base_url)
    url = f"{parsed.scheme}://{parsed.netloc}{verify_path(token)}"
    try:
        resp = await client.get(url)
    except Exception:
        return False
    return resp.status_code == 200 and resp.text.strip() == token


async def _resolve_txt(host: str) -> list[str]:
    """Return the host's TXT records as decoded strings (one per record)."""
    resolver = dns.asyncresolver.Resolver()
    resolver.lifetime = _DNS_TIMEOUT
    answers = await resolver.resolve(host, "TXT")
    return [b"".join(r.strings).decode("utf-8", "ignore").strip() for r in answers]


async def confirm_dns_ownership(host: str, token: str) -> bool:
    """True iff the host publishes a `sentinel-verify=<token>` TXT record.

    DNS control proves ownership of the whole domain — stronger than a writable
    path on the web root. The lookup makes no connection to the target itself.
    """
    if not token_is_well_formed(token) or not host:
        return False
    try:
        records = await _resolve_txt(host)
    except Exception:
        return False
    return dns_record(token) in records


async def confirm_ownership(client: httpx.AsyncClient, base_url: str, token: str) -> bool:
    """True if the caller proves control of `base_url` by *either* method.

    Tries the well-known file first (one request on an already-open client),
    then falls back to the DNS TXT record. Whichever the owner set up wins.
    """
    if await confirm_file_ownership(client, base_url, token):
        return True
    return await confirm_dns_ownership(urlparse(base_url).hostname or "", token)


async def verify_domain(
    url: str, token: str, *, timeout: float = 10.0, allow_private: bool = False
) -> str | None:
    """Standalone ownership check (used by the /api/verify endpoint).

    Returns the method that succeeded ("file" or "dns"), or None if neither did.
    """
    from .scanner import normalize_url  # local import avoids a circular dependency

    target = normalize_url(url)
    host = urlparse(target).hostname or ""

    if not allow_private and host_is_blocked(host):
        return None

    async with httpx.AsyncClient(
        follow_redirects=True,
        timeout=timeout,
        headers={"User-Agent": "SentinelScanner/verify (+domain ownership check)"},
        verify=False,
        max_redirects=3,
        event_hooks={} if allow_private else {"request": [guard_request]},
    ) as client:
        if await confirm_file_ownership(client, target, token):
            return "file"
    if await confirm_dns_ownership(host, token):
        return "dns"
    return None
