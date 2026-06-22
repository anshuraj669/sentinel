"""TLS/SSL certificate and protocol checks (stdlib ssl, no heavy deps)."""
from __future__ import annotations

import asyncio
import re
import socket
import ssl
from datetime import datetime, timezone

from ..context import ScanContext
from ..models import Finding, Severity, make_finding
from .base import Check

_WEAK_PROTOCOLS = {"TLSv1", "TLSv1.1", "SSLv3", "SSLv2"}

# Legacy protocol versions we actively try to negotiate, to prove they're still
# enabled (the negotiated version alone only tells us the *highest* on offer).
_LEGACY_VERSIONS = {
    "TLS 1.0": getattr(ssl.TLSVersion, "TLSv1", None),
    "TLS 1.1": getattr(ssl.TLSVersion, "TLSv1_1", None),
}

# Substrings in a cipher name that mark it as cryptographically weak.
_WEAK_CIPHER_TOKENS = ("RC4", "3DES", "DES-CBC", "DES_CBC", "NULL", "EXPORT", "EXP-", "MD5", "ANON", "ADH", "AECDH")


def _cipher_is_weak(name: str | None, bits: int | None) -> bool:
    """A cipher is weak if its name flags a broken algorithm or it's < 128-bit."""
    if not name:
        return False
    upper = name.upper()
    if any(tok in upper for tok in _WEAK_CIPHER_TOKENS):
        return True
    return bits is not None and bits < 128


def _probe(host: str, port: int) -> dict:
    """Blocking TLS probe. Returns cert info + negotiated protocol + any error."""
    result: dict = {
        "verified": False, "error": None, "version": None, "cert": None, "cipher": None,
    }

    # First: a verifying handshake so we learn about trust/expiry/hostname issues.
    try:
        vctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=10) as sock:
            with vctx.wrap_socket(sock, server_hostname=host) as ssock:
                result["verified"] = True
                result["version"] = ssock.version()
                result["cert"] = ssock.getpeercert()
                result["cipher"] = ssock.cipher()
    except ssl.SSLCertVerificationError as exc:
        result["error"] = f"certificate verification failed: {exc.verify_message or exc}"
    except (ssl.SSLError, OSError) as exc:
        result["error"] = str(exc)

    # If verification failed we still want the negotiated protocol/cipher, so
    # retry without verification (we are auditing, not trusting, this host).
    if result["version"] is None:
        try:
            nctx = ssl.create_default_context()
            nctx.check_hostname = False
            nctx.verify_mode = ssl.CERT_NONE
            with socket.create_connection((host, port), timeout=10) as sock:
                with nctx.wrap_socket(sock, server_hostname=host) as ssock:
                    result["version"] = ssock.version()
                    result["cipher"] = ssock.cipher()
        except (ssl.SSLError, OSError) as exc:
            if result["error"] is None:
                result["error"] = str(exc)

    return result


def _legacy_version_enabled(host: str, port: int, version) -> bool:
    """True iff the server completes a handshake pinned to `version`.

    Only ever returns True on a *successful* legacy handshake, so a local OpenSSL
    that can't offer the old protocol yields a (safe) negative, never a false
    positive.
    """
    if version is None:
        return False
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.minimum_version = version
        ctx.maximum_version = version
    except (ssl.SSLError, ValueError):
        return False
    try:
        with socket.create_connection((host, port), timeout=8) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                return ssock.version() is not None
    except (ssl.SSLError, OSError):
        return False


def _weak_cipher_accepted(host: str, port: int):
    """Offer only weak ciphers; return the negotiated cipher tuple if accepted."""
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        try:
            ctx.set_ciphers("RC4:3DES:DES:EXPORT:eNULL:aNULL:MD5:@SECLEVEL=0")
        except ssl.SSLError:
            return None  # local OpenSSL can't even offer these — inconclusive
    except (ssl.SSLError, ValueError):
        return None
    try:
        with socket.create_connection((host, port), timeout=8) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                return ssock.cipher()
    except (ssl.SSLError, OSError):
        return None


class TLSCheck(Check):
    id = "tls"
    name = "Encryption (TLS/SSL)"
    category = "Encryption"
    needs_home = False

    async def run(self, ctx: ScanContext) -> list[Finding]:
        host = ctx.hostname
        if not host:
            return []
        port = ctx.port or 443
        findings: list[Finding] = []

        info = await asyncio.to_thread(_probe, host, port)

        if info["version"] is None and info["error"]:
            # Could not establish TLS at all.
            findings.append(
                make_finding(
                    check=self.id,
                    title="Site does not appear to support secure HTTPS",
                    severity=Severity.HIGH,
                    category=self.category,
                    what_it_means=(
                        "We couldn't make a secure encrypted connection to your "
                        "site. Anything customers type (logins, addresses, card "
                        "details) could be read by others on the network."
                    ),
                    recommendation=(
                        "Install a TLS certificate and serve your site over https. "
                        "Free certificates are available from Let's Encrypt, and most "
                        "hosts offer one-click HTTPS."
                    ),
                    location=f"{host}:{port}",
                    evidence=str(info["error"]),
                )
            )
            return findings

        if not info["verified"] and info["error"]:
            findings.append(
                make_finding(
                    check=self.id,
                    title="TLS certificate is not trusted",
                    severity=Severity.HIGH,
                    category=self.category,
                    what_it_means=(
                        "Your security certificate is expired, self-signed, or "
                        "doesn't match your domain. Visitors will see scary browser "
                        "warnings and may leave."
                    ),
                    recommendation=(
                        "Renew or replace the certificate with one from a trusted "
                        "authority (Let's Encrypt is free) and make sure it covers "
                        "your exact domain name."
                    ),
                    location=f"{host}:{port}",
                    evidence=str(info["error"]),
                )
            )

        version = info["version"]
        if version in _WEAK_PROTOCOLS:
            findings.append(
                make_finding(
                    check=self.id,
                    title=f"Outdated encryption protocol in use ({version})",
                    severity=Severity.MEDIUM,
                    category=self.category,
                    what_it_means=(
                        "Your site negotiated an old, weak encryption protocol that "
                        "has known flaws. Modern browsers are dropping support for it."
                    ),
                    recommendation=(
                        "Configure your server to require TLS 1.2 or higher and "
                        "disable TLS 1.0/1.1 and SSL."
                    ),
                    location=f"{host}:{port}",
                    evidence=f"Negotiated protocol: {version}",
                )
            )

        # Certificate expiry.
        cert = info.get("cert")
        if cert and cert.get("notAfter"):
            try:
                expires = datetime.strptime(
                    cert["notAfter"], "%b %d %H:%M:%S %Y %Z"
                ).replace(tzinfo=timezone.utc)
                days_left = (expires - datetime.now(timezone.utc)).days
                if days_left < 0:
                    sev, title = Severity.HIGH, "TLS certificate has expired"
                elif days_left < 15:
                    sev, title = Severity.MEDIUM, "TLS certificate expires very soon"
                elif days_left < 30:
                    sev, title = Severity.LOW, "TLS certificate expires soon"
                else:
                    sev = None
                    title = ""
                if sev is not None:
                    findings.append(
                        make_finding(
                            check=self.id,
                            title=title,
                            severity=sev,
                            category=self.category,
                            what_it_means=(
                                "When the certificate expires, every visitor gets a "
                                "full-page security warning and your site looks broken "
                                "or unsafe."
                            ),
                            recommendation=(
                                "Renew the certificate now and set up automatic "
                                "renewal so this can't happen again (Let's Encrypt + "
                                "certbot does this automatically)."
                            ),
                            location=f"{host}:{port}",
                            evidence=f"Expires {cert['notAfter']} ({days_left} days left).",
                        )
                    )
            except ValueError:
                pass

        # --- TLS depth: legacy protocols still enabled, and weak ciphers -------
        # Run the extra handshake probes concurrently (each is blocking I/O).
        legacy_items = list(_LEGACY_VERSIONS.items())
        probe_results = await asyncio.gather(
            *(asyncio.to_thread(_legacy_version_enabled, host, port, v) for _, v in legacy_items),
            asyncio.to_thread(_weak_cipher_accepted, host, port),
        )
        legacy_flags = probe_results[:len(legacy_items)]
        weak_cipher = probe_results[-1]

        enabled_legacy = [name for (name, _), ok in zip(legacy_items, legacy_flags) if ok]
        if enabled_legacy:
            findings.append(
                make_finding(
                    check=self.id,
                    title=f"Old TLS protocols still enabled ({', '.join(enabled_legacy)})",
                    severity=Severity.MEDIUM,
                    category=self.category,
                    what_it_means=(
                        "Even though newer encryption is available, your server still "
                        "accepts old, broken protocols. An attacker can force a "
                        "connection down to the weak version and attack it (a downgrade "
                        "attack). Card processors (PCI-DSS) require these to be off."
                    ),
                    recommendation=(
                        "Disable TLS 1.0 and TLS 1.1 on your server/CDN and require "
                        "TLS 1.2 or higher."
                    ),
                    location=f"{host}:{port}",
                    evidence=f"Completed a handshake using {', '.join(enabled_legacy)}.",
                    references=["https://www.ssllabs.com/ssltest/"],
                )
            )

        # Weak ciphers: either the *negotiated* cipher is weak, or the server
        # agreed to a deliberately weak-only handshake.
        weak_reason = None
        neg = info.get("cipher")
        if neg and _cipher_is_weak(neg[0], neg[2]):
            weak_reason = f"Negotiated weak cipher {neg[0]} ({neg[2]}-bit)."
        elif weak_cipher and _cipher_is_weak(weak_cipher[0], weak_cipher[2]):
            weak_reason = f"Server accepted weak cipher {weak_cipher[0]} ({weak_cipher[2]}-bit)."
        if weak_reason:
            findings.append(
                make_finding(
                    check=self.id,
                    title="Weak TLS cipher suites accepted",
                    severity=Severity.MEDIUM,
                    category=self.category,
                    what_it_means=(
                        "Your server supports old, weak encryption ciphers (such as RC4, "
                        "3DES, export-grade or anonymous suites). These can be broken, "
                        "letting an attacker decrypt traffic between you and your visitors."
                    ),
                    recommendation=(
                        "Restrict your server to strong, modern cipher suites "
                        "(AES-GCM / ChaCha20) and disable RC4, 3DES, DES, NULL, EXPORT "
                        "and anonymous ciphers. Aim for an SSL Labs grade of A."
                    ),
                    location=f"{host}:{port}",
                    evidence=weak_reason,
                    references=["https://ssl-config.mozilla.org/"],
                )
            )

        # --- HSTS preload eligibility (only if HSTS is already present) --------
        hsts_finding = self._hsts_quality(ctx, host, port)
        if hsts_finding:
            findings.append(hsts_finding)

        return findings

    def _hsts_quality(self, ctx: ScanContext, host: str, port: int) -> Finding | None:
        """If HSTS is set but not preload-eligible, suggest hardening it.

        (Missing-HSTS is reported by the security-headers check; here we only
        grade the quality of an HSTS header that already exists.)"""
        resp = ctx.home_response
        if resp is None or not ctx.is_https:
            return None
        hsts = next((v for k, v in resp.headers.items()
                     if k.lower() == "strict-transport-security"), None)
        if not hsts:
            return None
        value = hsts.lower()
        m = re.search(r"max-age\s*=\s*(\d+)", value)
        max_age = int(m.group(1)) if m else 0
        has_subdomains = "includesubdomains" in value
        has_preload = "preload" in value
        if max_age >= 31536000 and has_subdomains and has_preload:
            return None  # already preload-eligible
        missing = []
        if max_age < 31536000:
            missing.append("max-age ≥ 31536000 (1 year)")
        if not has_subdomains:
            missing.append("includeSubDomains")
        if not has_preload:
            missing.append("preload")
        return make_finding(
            check=self.id,
            title="HSTS is set but not eligible for browser preloading",
            severity=Severity.LOW,
            category=self.category,
            what_it_means=(
                "You have HSTS, which is good, but it isn't strong enough to be added to "
                "the browsers' built-in preload list. Until then, a visitor's very first "
                "request can still be hijacked before HSTS kicks in."
            ),
            recommendation=(
                "Strengthen the header to `Strict-Transport-Security: max-age=31536000; "
                "includeSubDomains; preload`, then submit your domain at "
                "hstspreload.org. Only do this once every subdomain works over HTTPS."
            ),
            location=f"{host}:{port}",
            evidence=f"Current HSTS missing: {', '.join(missing)}. Header: {hsts[:120]}",
            references=["https://hstspreload.org/"],
        )
