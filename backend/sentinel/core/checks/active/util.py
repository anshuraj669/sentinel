"""Helpers shared by the active injection checks."""
from __future__ import annotations

import difflib

import httpx

from ...context import ScanContext
from ...injection import InjectionPoint


def similarity(a: str, b: str) -> float:
    """Rough 0..1 similarity of two response bodies (length-bounded for speed)."""
    a, b = a[:6000], b[:6000]
    if not a and not b:
        return 1.0
    return difflib.SequenceMatcher(None, a, b).ratio()


def dedup_points(points: list[InjectionPoint], limit: int) -> list[InjectionPoint]:
    """Test each (url-path, param) only once, even across GET/POST duplicates."""
    seen: set[tuple[str, str]] = set()
    out: list[InjectionPoint] = []
    for p in points:
        key = (p.url, p.param)
        if key in seen:
            continue
        seen.add(key)
        out.append(p)
        if len(out) >= limit:
            break
    return out


async def baseline(ctx: ScanContext, point: InjectionPoint) -> tuple[str, float]:
    """Fetch the point with its original value; return (body, elapsed_seconds)."""
    resp = await ctx.send(point, point.baseline_value)
    if resp is None:
        return "", 0.0
    return resp.text or "", _elapsed(resp)


def _elapsed(resp: httpx.Response) -> float:
    try:
        return resp.elapsed.total_seconds()
    except Exception:
        return 0.0
