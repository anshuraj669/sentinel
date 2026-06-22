"""Passive subdomain / attack-surface discovery via Certificate Transparency.

Every TLS certificate ever issued for a domain is published in public
Certificate Transparency logs. Querying them (through crt.sh) reveals subdomains
that exist without ever touching the customer's own servers — completely passive
reconnaissance. Seeing the full list helps an owner notice forgotten staging,
admin or dev hosts that shouldn't be exposed.
"""
from __future__ import annotations

import ipaddress

from ..context import ScanContext
from ..models import Finding, Severity, make_finding
from .base import Check

_CRT_SH = "https://crt.sh/?q=%25.{domain}&output=json"
_MAX_LISTED = 80

# Subdomain prefixes that usually point at non-production or sensitive systems
# that owners often don't realise are publicly reachable.
_RISKY_LABELS = {
    "dev", "develop", "development", "stage", "staging", "test", "testing",
    "qa", "uat", "preprod", "pre-prod", "beta", "demo", "sandbox", "old",
    "admin", "internal", "intranet", "vpn", "jenkins", "gitlab", "jira",
    "grafana", "kibana", "phpmyadmin", "pma", "backup", "db", "database",
}


def _apex(hostname: str) -> str:
    return hostname[4:] if hostname.lower().startswith("www.") else hostname


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _risky(sub: str, domain: str) -> bool:
    prefix = sub[: -(len(domain) + 1)] if sub.endswith("." + domain) else sub
    labels = prefix.split(".")
    return any(label in _RISKY_LABELS for label in labels)


class SubdomainDiscoveryCheck(Check):
    id = "subdomains"
    name = "Subdomain / attack-surface discovery"
    category = "Attack surface"
    needs_home = False

    async def run(self, ctx: ScanContext) -> list[Finding]:
        host = ctx.hostname
        if not host or _is_ip(host):
            return []
        domain = _apex(host)

        resp = await ctx.fetch(_CRT_SH.format(domain=domain), timeout=20.0)
        if resp is None or resp.status_code != 200:
            return []
        try:
            entries = resp.json()
        except Exception:
            return []

        subs: set[str] = set()
        for entry in entries:
            names = str(entry.get("name_value", "")).splitlines()
            for raw in names:
                name = raw.strip().lower().lstrip("*.")
                if not name or "@" in name:
                    continue
                if name == domain or name.endswith("." + domain):
                    subs.add(name)
        subs.discard(domain)  # the apex itself isn't a "subdomain" finding
        if not subs:
            return []

        ordered = sorted(subs)
        risky = sorted(s for s in subs if _risky(s, domain))

        findings: list[Finding] = []

        shown = ordered[:_MAX_LISTED]
        more = len(ordered) - len(shown)
        listing = ", ".join(shown) + (f" … (+{more} more)" if more > 0 else "")
        findings.append(make_finding(
            check=self.id,
            title=f"{len(ordered)} subdomain{'s' if len(ordered) != 1 else ''} discovered in public records",
            severity=Severity.INFO,
            category=self.category,
            what_it_means=(
                "These hostnames for your domain appear in public Certificate "
                "Transparency logs. Each one is a door into your organisation — the more "
                "there are, the bigger your attack surface. Make sure every one is meant "
                "to be public and is kept patched."
            ),
            recommendation=(
                "Review the list and decommission or firewall any host you don't need "
                "exposed. Treat forgotten subdomains as a real risk — they're a common "
                "entry point and a subdomain-takeover target."
            ),
            location=domain,
            evidence=listing,
            references=["https://crt.sh/?q=%25." + domain],
        ))

        if risky:
            shown_r = risky[:_MAX_LISTED]
            more_r = len(risky) - len(shown_r)
            findings.append(make_finding(
                check=self.id,
                title="Non-production / sensitive subdomains are publicly visible",
                severity=Severity.LOW,
                category=self.category,
                what_it_means=(
                    "Some of your subdomains look like development, staging, admin or "
                    "internal systems. These are frequently less protected than "
                    "production and are a favourite target for attackers."
                ),
                recommendation=(
                    "Put staging/admin/internal hosts behind a VPN, IP allow-list or "
                    "authentication, and remove any that are no longer used."
                ),
                location=domain,
                evidence=", ".join(shown_r) + (f" … (+{more_r} more)" if more_r > 0 else ""),
            ))

        return findings
