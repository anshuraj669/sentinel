"""TLS/SSL certificate and protocol checks (stdlib ssl, no heavy deps)."""
from __future__ import annotations

import asyncio
import socket
import ssl
from datetime import datetime, timezone

from ..context import ScanContext
from ..models import Finding, Severity, make_finding
from .base import Check

_WEAK_PROTOCOLS = {"TLSv1", "TLSv1.1", "SSLv3", "SSLv2"}


def _probe(host: str, port: int) -> dict:
    """Blocking TLS probe. Returns cert info + negotiated protocol + any error."""
    result: dict = {"verified": False, "error": None, "version": None, "cert": None}

    # First: a verifying handshake so we learn about trust/expiry/hostname issues.
    try:
        vctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=10) as sock:
            with vctx.wrap_socket(sock, server_hostname=host) as ssock:
                result["verified"] = True
                result["version"] = ssock.version()
                result["cert"] = ssock.getpeercert()
    except ssl.SSLCertVerificationError as exc:
        result["error"] = f"certificate verification failed: {exc.verify_message or exc}"
    except (ssl.SSLError, OSError) as exc:
        result["error"] = str(exc)

    # If verification failed we still want the negotiated protocol version, so
    # retry without verification (we are auditing, not trusting, this host).
    if result["version"] is None:
        try:
            nctx = ssl.create_default_context()
            nctx.check_hostname = False
            nctx.verify_mode = ssl.CERT_NONE
            with socket.create_connection((host, port), timeout=10) as sock:
                with nctx.wrap_socket(sock, server_hostname=host) as ssock:
                    result["version"] = ssock.version()
        except (ssl.SSLError, OSError) as exc:
            if result["error"] is None:
                result["error"] = str(exc)

    return result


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

        return findings
