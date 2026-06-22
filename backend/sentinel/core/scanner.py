"""The scan orchestrator: fetch the homepage, (optionally) crawl, run every
check, score it."""
from __future__ import annotations

import asyncio
import logging
import os
import time
import warnings
from datetime import datetime, timezone
from urllib.parse import parse_qsl, urlparse, urlunparse

import httpx

from .checks import DEEP_CHECKS, STANDARD_CHECKS, Check
from .compliance import annotate as annotate_compliance
from .context import ScanConfig, ScanContext
from .crawler import crawl
from .injection import InjectionPoint
from .models import CheckOutcome, Finding, ScanResult
from .netguard import guard_request, host_is_blocked
from .ownership import OwnershipUnverified, confirm_ownership
from .scoring import compute_score, grade_for, headline, summarize

logger = logging.getLogger("sentinel")

_USER_AGENT = "SentinelScanner/0.2 (+website security audit; authorized use only)"


def normalize_url(target: str) -> str:
    target = target.strip()
    if not target:
        raise ValueError("Empty target")
    if not target.startswith(("http://", "https://")):
        target = "https://" + target
    parsed = urlparse(target)
    if not parsed.netloc:
        raise ValueError(f"Could not understand URL: {target!r}")
    return target


def _seed_points(ctx: ScanContext) -> None:
    """Always-available injection points from the entry URL's own query string."""
    parsed = urlparse(ctx.final_url)
    pairs = parse_qsl(parsed.query, keep_blank_values=True)
    if not pairs:
        return
    base = urlunparse(parsed._replace(query="", fragment=""))
    params = tuple(pairs)
    ctx.injection_points = [
        InjectionPoint(url=base, method="GET", param=name, where="query", params=params)
        for name, _ in pairs
    ]


async def _run_check(check: Check, ctx: ScanContext) -> CheckOutcome:
    if check.needs_home and ctx.home_response is None:
        return CheckOutcome(check=check.id, name=check.name, skipped=True)
    try:
        findings = await check.run(ctx)
        return CheckOutcome(check=check.id, name=check.name, findings=findings)
    except Exception as exc:  # one bad check must never sink the whole scan
        logger.warning("check %s failed: %s", check.id, exc)
        return CheckOutcome(check=check.id, name=check.name, error=str(exc))


async def scan(
    target: str,
    *,
    profile: str = "standard",
    config: ScanConfig | None = None,
    timeout: float = 15.0,
    allow_private: bool = False,
    verification_token: str | None = None,
) -> ScanResult:
    """Run a security audit against `target`.

    profile="standard": fast, safe, low-noise checks (default).
    profile="deep": also crawls the site and runs active injection tests
    (SQLi, XSS, command injection, etc.) with non-destructive payloads. Only use
    against sites you are authorized to test.

    By default an SSRF guard refuses internal/loopback/private targets and blocks
    every redirect and crawled link that resolves to such an address. Pass
    ``allow_private=True`` (or set ``SENTINEL_ALLOW_PRIVATE_TARGETS=1``) only when
    intentionally scanning a host on a trusted private network — e.g. a local
    test fixture. The HTTP API never enables this.

    Deep mode actively attacks the target, so it additionally requires proof of
    domain control: the caller passes ``verification_token`` and the target must
    serve that token at its ``/.well-known/sentinel-verify-<token>.txt`` path.
    Verification is skipped under ``allow_private`` (local/dev override).
    """
    target = normalize_url(target)
    allow_private = allow_private or os.environ.get("SENTINEL_ALLOW_PRIVATE_TARGETS") in ("1", "true", "True")
    # SSRF guard: refuse internal/loopback targets up front (covers the CLI,
    # which doesn't go through the API's check). Redirects and crawled links are
    # blocked separately by the client request hook below.
    if not allow_private and host_is_blocked(urlparse(target).hostname or ""):
        raise ValueError("Refusing to scan an internal/private network address.")
    if config is None:
        config = ScanConfig(profile=profile)
    else:
        config.profile = profile
    checks = STANDARD_CHECKS + (DEEP_CHECKS if config.is_deep else [])

    started = datetime.now(timezone.utc)
    t0 = time.monotonic()

    # We are auditing, not trusting, this host: don't let a bad certificate abort
    # the scan — the TLS check verifies certificates separately and reports issues.
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        async with httpx.AsyncClient(
            follow_redirects=True,
            timeout=timeout,
            headers={"User-Agent": _USER_AGENT},
            verify=False,
            max_redirects=5,
            # Enforce the SSRF guard on the initial request AND every redirect
            # hop, so a target can't 3xx-bounce us into the internal network.
            event_hooks={} if allow_private else {"request": [guard_request]},
        ) as client:
            ctx = ScanContext(target, client, config)

            # Deep mode actively attacks the target — require live proof that the
            # caller controls this domain before doing anything intrusive.
            if config.is_deep and not allow_private:
                if not await confirm_ownership(client, target, verification_token or ""):
                    raise OwnershipUnverified(
                        "Deep scan requires proof you control this domain. Publish "
                        "the verification file at its /.well-known/ path, then retry."
                    )

            reachable = True
            try:
                resp = await ctx.request("GET", target)
                if resp is None:
                    raise RuntimeError("no response")
                ctx.home_response = resp
                ctx.home_text = resp.text
                ctx.final_url = str(resp.url)
                ctx.scheme = urlparse(ctx.final_url).scheme
                ctx.is_https = ctx.scheme == "https"
            except Exception as exc:
                logger.warning("could not fetch homepage for %s: %s", target, exc)
                reachable = False

            if reachable:
                _seed_points(ctx)
                if config.is_deep:
                    try:
                        await crawl(ctx)
                    except Exception as exc:
                        logger.warning("crawl failed: %s", exc)

            outcomes = await asyncio.gather(*(_run_check(c, ctx) for c in checks))

    findings: list[Finding] = []
    errored: list[str] = []
    run_ids: list[str] = []
    for outcome in outcomes:
        run_ids.append(outcome.check)
        if outcome.error:
            errored.append(outcome.check)
        findings.extend(outcome.findings)

    # Cross-reference every finding to OWASP/PCI-DSS/CIS controls.
    annotate_compliance(findings)

    # Sort: most severe first, then by category for a readable report.
    findings.sort(key=lambda f: (-f.severity.rank, f.category, f.title))

    finished = datetime.now(timezone.utc)
    score = compute_score(findings)
    summary = summarize(findings)

    return ScanResult(
        target=target,
        final_url=ctx.final_url if reachable else None,
        reachable=reachable,
        profile=config.profile,
        pages_scanned=len(ctx.pages) or (1 if reachable else 0),
        params_tested=len(ctx.injection_points),
        requests_made=ctx.requests_made,
        budget_exceeded=ctx.budget_exceeded,
        started_at=started,
        finished_at=finished,
        duration_seconds=round(time.monotonic() - t0, 2),
        score=score,
        grade=grade_for(score),
        headline=headline(score, summary)
        if reachable
        else "We couldn't reach this site. Check the address is correct and online.",
        findings=findings,
        summary=summary,
        checks_run=run_ids,
        checks_with_errors=errored,
    )
