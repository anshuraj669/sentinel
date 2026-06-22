"""DNS and email-authentication hygiene checks (passive, read-only).

Looks up a handful of DNS records that protect a brand from email spoofing and
certificate mis-issuance — SPF, DMARC, DKIM, MTA-STS, CAA, DNSSEC — and probes
the domain's authoritative nameservers for an open zone transfer (AXFR), a
classic misconfiguration that leaks every DNS record.

All lookups are read-only and target public DNS infrastructure, not the website
itself, so this runs in the safe "standard" profile. The AXFR probe is guarded by
the same SSRF rules as HTTP requests: nameservers that resolve to internal
addresses are skipped.
"""
from __future__ import annotations

import asyncio
import ipaddress

import dns.asyncresolver
import dns.exception
import dns.query
import dns.resolver
import dns.zone

from ..context import ScanContext
from ..models import Finding, Severity, make_finding
from ..netguard import host_is_blocked
from .base import Check

# DKIM uses a per-domain "selector"; there's no way to enumerate them, so we try
# the selectors used by the common mail providers before giving up.
_COMMON_DKIM_SELECTORS = (
    "default", "google", "selector1", "selector2", "k1", "k2", "dkim",
    "mail", "mandrill", "mailjet", "smtp", "s1", "s2", "fm1", "fm2", "fm3",
)
_TIMEOUT = 5.0
_AXFR_TIMEOUT = 4.0
_REF_EMAIL = "https://www.cloudflare.com/learning/dns/dns-records/dns-spf-record/"


def _apex(hostname: str) -> str:
    """The domain to look records up on — strip a leading www. label."""
    return hostname[4:] if hostname.lower().startswith("www.") else hostname


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


class DnsEmailCheck(Check):
    id = "dns-email"
    name = "DNS & email security"
    category = "DNS & email"
    needs_home = False

    async def run(self, ctx: ScanContext) -> list[Finding]:
        host = ctx.hostname
        if not host or _is_ip(host):
            return []  # DNS records only make sense for named domains
        domain = _apex(host)

        resolver = dns.asyncresolver.Resolver()
        resolver.lifetime = _TIMEOUT
        resolver.timeout = _TIMEOUT

        # Fan out the independent lookups; one failing must not sink the rest.
        spf, dmarc, dkim, mta_sts, caa, dnssec, axfr = await asyncio.gather(
            self._spf(resolver, domain),
            self._dmarc(resolver, domain),
            self._dkim(resolver, domain),
            self._mta_sts(resolver, domain),
            self._caa(resolver, domain),
            self._dnssec(resolver, domain),
            self._zone_transfer(resolver, domain),
        )
        findings = [f for f in (spf, dmarc, dkim, mta_sts, caa, dnssec) if f]
        findings.extend(axfr)
        return findings

    async def _txt(self, resolver, name: str) -> list[str]:
        try:
            answers = await resolver.resolve(name, "TXT")
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN,
                dns.resolver.NoNameservers, dns.exception.DNSException):
            return []
        return [b"".join(r.strings).decode("utf-8", "ignore").strip() for r in answers]

    async def _spf(self, resolver, domain: str) -> Finding | None:
        records = [r for r in await self._txt(resolver, domain) if r.lower().startswith("v=spf1")]
        if not records:
            return make_finding(
                check=self.id,
                title="No SPF record — your domain can be spoofed in email",
                severity=Severity.MEDIUM,
                category=self.category,
                what_it_means=(
                    "Without an SPF record, anyone can send email that appears to come "
                    "from your domain. Scammers use this to phish your customers and "
                    "staff while impersonating your business."
                ),
                recommendation=(
                    "Publish an SPF TXT record listing who may send mail for you, ending "
                    "in `-all` (hard fail), e.g. `v=spf1 include:_spf.google.com -all`. "
                    "If you never send email, use `v=spf1 -all`."
                ),
                location=domain,
                evidence="No `v=spf1` TXT record found.",
                references=[_REF_EMAIL],
            )
        spf = records[0]
        if " +all" in spf or spf.rstrip().endswith("+all") or "?all" in spf:
            return make_finding(
                check=self.id,
                title="SPF record is too permissive (allows anyone to send)",
                severity=Severity.MEDIUM,
                category=self.category,
                what_it_means=(
                    "Your SPF record ends in `+all`/`?all`, which tells receiving mail "
                    "servers to accept mail from any source as if it were yours — that "
                    "defeats the purpose of SPF."
                ),
                recommendation="End the SPF record in `-all` (or at least `~all`) instead of `+all`/`?all`.",
                location=domain,
                evidence=spf[:200],
                references=[_REF_EMAIL],
            )
        return None

    async def _dmarc(self, resolver, domain: str) -> Finding | None:
        records = [r for r in await self._txt(resolver, f"_dmarc.{domain}")
                   if r.lower().startswith("v=dmarc1")]
        if not records:
            return make_finding(
                check=self.id,
                title="No DMARC record — spoofed email won't be rejected",
                severity=Severity.MEDIUM,
                category=self.category,
                what_it_means=(
                    "DMARC tells mail providers what to do with email that fails your "
                    "SPF/DKIM checks. Without it, forged email pretending to be you is "
                    "more likely to land in your customers' inboxes."
                ),
                recommendation=(
                    "Publish a DMARC TXT record at `_dmarc.<domain>`. Start with "
                    "`v=DMARC1; p=none; rua=mailto:you@domain` to monitor, then move to "
                    "`p=quarantine` and finally `p=reject`."
                ),
                location=f"_dmarc.{domain}",
                evidence="No `v=DMARC1` TXT record found.",
                references=["https://dmarc.org/"],
            )
        policy = records[0].lower()
        if "p=none" in policy:
            return make_finding(
                check=self.id,
                title="DMARC is in monitor-only mode (p=none)",
                severity=Severity.LOW,
                category=self.category,
                what_it_means=(
                    "Your DMARC policy is set to `p=none`, which only watches but never "
                    "blocks spoofed email. Forged messages are still delivered."
                ),
                recommendation=(
                    "Once you've confirmed legitimate mail passes, tighten the policy to "
                    "`p=quarantine` and then `p=reject`."
                ),
                location=f"_dmarc.{domain}",
                evidence=records[0][:200],
                references=["https://dmarc.org/"],
            )
        return None

    async def _dkim(self, resolver, domain: str) -> Finding | None:
        async def has_selector(sel: str) -> bool:
            name = f"{sel}._domainkey.{domain}"
            if await self._txt(resolver, name):
                return True
            try:  # some providers publish DKIM as a CNAME to their key host
                await resolver.resolve(name, "CNAME")
                return True
            except dns.exception.DNSException:
                return False

        results = await asyncio.gather(*(has_selector(s) for s in _COMMON_DKIM_SELECTORS))
        if any(results):
            return None
        return make_finding(
            check=self.id,
            title="No DKIM signing found at common selectors",
            severity=Severity.INFO,
            category=self.category,
            what_it_means=(
                "We couldn't find a DKIM key at the selectors mail providers usually "
                "use. DKIM cryptographically signs your outgoing email so receivers can "
                "tell it really came from you. (If you use a custom selector, you can "
                "ignore this.)"
            ),
            recommendation=(
                "Enable DKIM signing with your email provider and publish the key they "
                "give you as a TXT record at `<selector>._domainkey.<domain>`."
            ),
            location=f"*._domainkey.{domain}",
            evidence=f"No DKIM TXT/CNAME at selectors: {', '.join(_COMMON_DKIM_SELECTORS[:6])}…",
            references=["https://www.cloudflare.com/learning/dns/dns-records/dns-dkim-record/"],
        )

    async def _mta_sts(self, resolver, domain: str) -> Finding | None:
        if [r for r in await self._txt(resolver, f"_mta-sts.{domain}") if "v=STSv1" in r]:
            return None
        return make_finding(
            check=self.id,
            title="No MTA-STS policy (mail can be downgraded to plaintext)",
            severity=Severity.INFO,
            category=self.category,
            what_it_means=(
                "MTA-STS forces other mail servers to use encryption when delivering "
                "email to you. Without it, an attacker on the network could strip the "
                "encryption and read inbound mail. (Only relevant if you receive email "
                "at this domain.)"
            ),
            recommendation=(
                "If this domain receives email, publish an `_mta-sts` TXT record and an "
                "`https://mta-sts.<domain>/.well-known/mta-sts.txt` policy file."
            ),
            location=f"_mta-sts.{domain}",
            evidence="No `v=STSv1` TXT record found.",
            references=["https://www.rfc-editor.org/rfc/rfc8461"],
        )

    async def _caa(self, resolver, domain: str) -> Finding | None:
        try:
            answers = await resolver.resolve(domain, "CAA")
            if len(answers):
                return None
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN,
                dns.resolver.NoNameservers, dns.exception.DNSException):
            pass
        return make_finding(
            check=self.id,
            title="No CAA record — any certificate authority can issue for your domain",
            severity=Severity.LOW,
            category=self.category,
            what_it_means=(
                "A CAA record restricts which certificate authorities are allowed to "
                "issue HTTPS certificates for your domain. Without one, a mistaken or "
                "malicious CA could issue a certificate for your site."
            ),
            recommendation=(
                "Add a CAA record naming your CA, e.g. "
                "`0 issue \"letsencrypt.org\"` (most DNS hosts support CAA records)."
            ),
            location=domain,
            evidence="No CAA record found.",
            references=["https://letsencrypt.org/docs/caa/"],
        )

    async def _dnssec(self, resolver, domain: str) -> Finding | None:
        try:
            answers = await resolver.resolve(domain, "DNSKEY")
            if len(answers):
                return None
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN,
                dns.resolver.NoNameservers, dns.exception.DNSException):
            pass
        return make_finding(
            check=self.id,
            title="DNSSEC is not enabled",
            severity=Severity.INFO,
            category=self.category,
            what_it_means=(
                "DNSSEC cryptographically signs your DNS so attackers can't forge it and "
                "redirect your visitors or email to a server they control. It isn't "
                "enabled for your domain."
            ),
            recommendation=(
                "Enable DNSSEC at your domain registrar / DNS host (usually a one-click "
                "toggle once your DNS provider supports it)."
            ),
            location=domain,
            evidence="No DNSKEY records found.",
            references=["https://www.icann.org/resources/pages/dnssec-what-is-it-why-important-2019-03-05-en"],
        )

    async def _zone_transfer(self, resolver, domain: str) -> list[Finding]:
        """Attempt an AXFR against each authoritative nameserver (SSRF-guarded)."""
        try:
            ns_answer = await resolver.resolve(domain, "NS")
        except dns.exception.DNSException:
            return []
        nameservers = [str(r.target).rstrip(".") for r in ns_answer]

        findings: list[Finding] = []
        for ns in nameservers:
            ip = await self._resolve_a(resolver, ns)
            if not ip or host_is_blocked(ip):  # don't AXFR an internal address
                continue
            record_count = await asyncio.to_thread(self._try_axfr, ip, domain)
            if record_count is not None:
                findings.append(make_finding(
                    check=self.id,
                    title="DNS zone transfer (AXFR) is open — your entire DNS is exposed",
                    severity=Severity.HIGH,
                    category=self.category,
                    what_it_means=(
                        "One of your nameservers handed us a full copy of your DNS zone. "
                        "That reveals every subdomain, mail server and internal hostname "
                        "you have — a detailed map an attacker can use to find weak spots."
                    ),
                    recommendation=(
                        "Disable zone transfers (AXFR) to the public, or restrict them to "
                        "your secondary nameservers' IPs only."
                    ),
                    location=f"{ns} ({ip})",
                    evidence=f"AXFR succeeded, {record_count} records returned.",
                    references=["https://owasp.org/www-community/attacks/DNS_Zone_Transfer"],
                ))
                break  # one proof is enough
        return findings

    async def _resolve_a(self, resolver, host: str) -> str | None:
        try:
            answers = await resolver.resolve(host, "A")
            return str(answers[0]) if len(answers) else None
        except dns.exception.DNSException:
            return None

    @staticmethod
    def _try_axfr(nameserver_ip: str, domain: str) -> int | None:
        """Blocking AXFR attempt. Returns record count on success, else None."""
        try:
            xfr = dns.query.xfr(nameserver_ip, domain, timeout=_AXFR_TIMEOUT, lifetime=_AXFR_TIMEOUT)
            zone = dns.zone.from_xfr(xfr)
            return sum(1 for _ in zone.nodes)
        except Exception:
            return None
