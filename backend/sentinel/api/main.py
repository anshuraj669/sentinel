"""FastAPI app — a stateless website security scanning engine.

Accounts, auth and scan history live in the Laravel + MySQL frontend; this
service just runs a scan and returns the report. It can be locked down with an
optional shared `SENTINEL_INTERNAL_KEY` for server-to-server calls.
"""
from __future__ import annotations

import os
from urllib.parse import urlparse

from fastapi import FastAPI, Header, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

from .. import __version__
from ..core.checks import DEEP_CHECKS, STANDARD_CHECKS
from ..core.models import ScanResult
from ..core.netguard import host_is_blocked
from ..core.ownership import OwnershipUnverified, dns_record, verify_domain, verify_path
from ..core.scanner import normalize_url, scan

app = FastAPI(
    title="Sentinel Scanner",
    version=__version__,
    description="Stateless website security scanning engine.",
)

# Browsers should not be able to call this engine cross-origin by default — it
# is meant for server-to-server calls from the Laravel app. Set
# SENTINEL_CORS_ORIGINS (comma-separated) only if a browser must call it.
_cors_origins = [
    o.strip() for o in os.environ.get("SENTINEL_CORS_ORIGINS", "").split(",") if o.strip()
]
if _cors_origins:
    app.add_middleware(
        CORSMiddleware,
        allow_origins=_cors_origins,
        allow_methods=["GET", "POST"],
        allow_headers=["Content-Type", "X-Internal-Key"],
    )


class ScanRequest(BaseModel):
    url: str
    # Deep mode actively attacks the target with non-destructive payloads and
    # therefore requires explicit authorization (a self-attested ToS flag) AND
    # live proof of domain control via the well-known verification token.
    deep: bool = False
    authorized: bool = False
    verification_token: str | None = None


class VerifyRequest(BaseModel):
    url: str
    token: str


def _require_internal_key(provided: str | None) -> None:
    expected = os.environ.get("SENTINEL_INTERNAL_KEY")
    if expected and provided != expected:
        raise HTTPException(status_code=401, detail="Invalid or missing internal key.")


def _is_private_target(url: str) -> bool:
    """Block scans against internal/loopback addresses (SSRF guard)."""
    return host_is_blocked(urlparse(url).hostname or "")


@app.get("/api/health")
async def health() -> dict:
    return {
        "status": "ok",
        "version": __version__,
        "checks": len(STANDARD_CHECKS),
        "deep_checks": len(DEEP_CHECKS),
    }


@app.get("/api/checks")
async def list_checks() -> list[dict]:
    return [
        {"id": c.id, "name": c.name, "category": c.category, "mode": mode}
        for mode, group in (("standard", STANDARD_CHECKS), ("deep", DEEP_CHECKS))
        for c in group
    ]


@app.post("/api/scan", response_model=ScanResult)
async def run_scan(
    req: ScanRequest,
    x_internal_key: str | None = Header(default=None),
) -> ScanResult:
    _require_internal_key(x_internal_key)

    try:
        target = normalize_url(req.url)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    if _is_private_target(target):
        raise HTTPException(
            status_code=400,
            detail="Refusing to scan internal/private network addresses.",
        )

    if req.deep and not req.authorized:
        raise HTTPException(
            status_code=403,
            detail=(
                "Deep mode actively attacks the target. Confirm you own or are "
                "authorized to test this site by setting authorized=true."
            ),
        )

    try:
        return await scan(
            target,
            profile="deep" if req.deep else "standard",
            verification_token=req.verification_token,
        )
    except OwnershipUnverified as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc


@app.post("/api/verify")
async def verify(
    req: VerifyRequest,
    x_internal_key: str | None = Header(default=None),
) -> dict:
    """Check whether a domain currently serves the caller's verification token.

    Used by the frontend's "Verify" button before it records a domain as owned.
    """
    _require_internal_key(x_internal_key)

    try:
        target = normalize_url(req.url)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    if _is_private_target(target):
        raise HTTPException(
            status_code=400,
            detail="Refusing to verify internal/private network addresses.",
        )

    method = await verify_domain(target, req.token)
    return {
        "verified": method is not None,
        "method": method,  # "file" | "dns" | null
        "url": target,
        "path": verify_path(req.token),
        "dns_record": dns_record(req.token),
    }
