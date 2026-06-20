"""SSRF guard — decide whether a host is safe for the scanner to connect to.

A web scanner fetches attacker-influenced URLs (the target, every redirect it
follows, and every link the crawler discovers). Without a guard, a target can
point — directly or via a redirect — at internal services: cloud metadata
(``169.254.169.254``), ``localhost`` admin panels, or RFC1918 hosts. This module
centralises the "is this host allowed?" decision so it can be enforced on
*every* request, not just the initial one.
"""
from __future__ import annotations

import asyncio
import ipaddress
import socket


class BlockedTarget(Exception):
    """Raised to abort an HTTP request aimed at a disallowed address."""


def _ip_blocked(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local  # covers 169.254/16 (cloud metadata) and fe80::/10
        or addr.is_reserved
        or addr.is_multicast
        or addr.is_unspecified  # 0.0.0.0 / ::
    )


def _strip_brackets(host: str) -> str:
    return host[1:-1] if host.startswith("[") and host.endswith("]") else host


def _literal_ip_block(host: str) -> bool | None:
    """If `host` is a literal IP, return whether it's blocked; else None."""
    try:
        ipaddress.ip_address(_strip_brackets(host))
    except ValueError:
        return None
    return _ip_blocked(_strip_brackets(host))


def host_is_blocked(host: str) -> bool:
    """Synchronous check: True if `host` resolves to a private/internal address.

    An empty host is blocked. A host that cannot be resolved is *not* blocked
    here (the connection will simply fail) — but note this leaves a DNS-rebinding
    window between resolution and connection; see SECURITY.md.
    """
    if not host:
        return True
    literal = _literal_ip_block(host)
    if literal is not None:
        return literal
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror:
        return False
    return any(_ip_blocked(info[4][0]) for info in infos)


async def ahost_is_blocked(host: str) -> bool:
    """Async variant used in the HTTP request hot path (non-blocking DNS)."""
    if not host:
        return True
    literal = _literal_ip_block(host)
    if literal is not None:
        return literal
    loop = asyncio.get_event_loop()
    try:
        infos = await loop.getaddrinfo(host, None)
    except socket.gaierror:
        return False
    return any(_ip_blocked(info[4][0]) for info in infos)


async def guard_request(request) -> None:
    """httpx request event hook — abort any request to a blocked host.

    Fires for the initial request *and every redirect hop*, so a target cannot
    bounce the scanner into the internal network with a 3xx response.
    """
    if await ahost_is_blocked(request.url.host):
        raise BlockedTarget(f"Refusing to connect to internal address: {request.url.host}")
