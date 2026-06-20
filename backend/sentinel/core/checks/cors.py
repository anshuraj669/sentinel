"""Detect dangerously permissive Cross-Origin Resource Sharing (CORS)."""
from __future__ import annotations

from ..context import ScanContext
from ..models import Finding, Severity, make_finding
from .base import Check

_EVIL_ORIGIN = "https://sentinel-cors-probe.example"


class CORSCheck(Check):
    id = "cors"
    name = "CORS policy"
    category = "Hardening"
    needs_home = False

    async def run(self, ctx: ScanContext) -> list[Finding]:
        resp = await ctx.fetch(ctx.final_url, headers={"Origin": _EVIL_ORIGIN}, timeout=10.0)
        if resp is None:
            return []
        acao = resp.headers.get("access-control-allow-origin", "")
        acac = resp.headers.get("access-control-allow-credentials", "").lower()

        reflects = acao == _EVIL_ORIGIN
        wildcard = acao == "*"

        if reflects and acac == "true":
            return [
                make_finding(
                    check=self.id,
                    title="Dangerous CORS policy: any website can read your data with credentials",
                    severity=Severity.HIGH,
                    category=self.category,
                    what_it_means=(
                        "Your server tells browsers that ANY other website is allowed "
                        "to make logged-in requests to it and read the response. A "
                        "malicious site could quietly read your users' private data."
                    ),
                    recommendation=(
                        "Never reflect arbitrary Origins while also allowing "
                        "credentials. Allow only a fixed list of trusted origins, and "
                        "only send `Access-Control-Allow-Credentials: true` for those."
                    ),
                    location=ctx.final_url,
                    evidence=f"Reflected Origin {_EVIL_ORIGIN} with Allow-Credentials: true.",
                )
            ]
        if wildcard and acac == "true":
            return [
                make_finding(
                    check=self.id,
                    title="Misconfigured CORS (wildcard origin with credentials)",
                    severity=Severity.MEDIUM,
                    category=self.category,
                    what_it_means=(
                        "Your CORS settings are contradictory and overly open, which "
                        "browsers may interpret in unsafe ways for cross-site requests."
                    ),
                    recommendation=(
                        "Replace `Access-Control-Allow-Origin: *` with an explicit list "
                        "of trusted origins when credentials are involved."
                    ),
                    location=ctx.final_url,
                    evidence="Access-Control-Allow-Origin: * with Allow-Credentials: true.",
                )
            ]
        return []
