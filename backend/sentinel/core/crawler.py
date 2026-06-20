"""A polite, same-origin crawler that discovers pages, forms and parameters.

Used only in deep mode. It feeds the active checks a list of injection points
(query-string params and form fields) to test. Bounded by page/depth/request
budgets so it never floods a target.
"""
from __future__ import annotations

from collections import deque
from html.parser import HTMLParser
from urllib.parse import parse_qsl, urldefrag, urljoin, urlparse, urlunparse

from .context import ScanContext
from .injection import Form, InjectionPoint

_CSRF_HINTS = ("csrf", "token", "authenticity", "nonce", "_token", "xsrf")


class _PageParser(HTMLParser):
    """Extracts links and forms (with their inputs) from one HTML page."""

    def __init__(self, base_url: str) -> None:
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        self.links: list[str] = []
        self.forms: list[Form] = []
        self._cur: Form | None = None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "a" and a.get("href"):
            self.links.append(urljoin(self.base_url, a["href"]))
        elif tag == "form":
            action = urljoin(self.base_url, a.get("action") or self.base_url)
            method = (a.get("method") or "GET").upper()
            self._cur = Form(action=action, method=method, inputs={}, source_page=self.base_url)
        elif tag in ("input", "textarea", "select") and self._cur is not None:
            name = a.get("name")
            if not name:
                return
            self._cur.inputs[name] = a.get("value", "")
            if a.get("type", "").lower() == "password":
                self._cur.has_password = True
            if any(h in name.lower() for h in _CSRF_HINTS):
                self._cur.has_csrf_token = True

    def handle_endtag(self, tag):
        if tag == "form" and self._cur is not None:
            self.forms.append(self._cur)
            self._cur = None


def _same_origin(a: str, b: str) -> bool:
    pa, pb = urlparse(a), urlparse(b)
    return (pa.scheme, pa.hostname, pa.port) == (pb.scheme, pb.hostname, pb.port)


def _split_query(url: str) -> tuple[str, list[tuple[str, str]]]:
    parsed = urlparse(url)
    base = urlunparse(parsed._replace(query="", fragment=""))
    return base, parse_qsl(parsed.query, keep_blank_values=True)


def _points_from_url(url: str) -> list[InjectionPoint]:
    base, pairs = _split_query(url)
    if not pairs:
        return []
    params = tuple(pairs)
    return [
        InjectionPoint(url=base, method="GET", param=name, where="query", params=params)
        for name, _ in pairs
    ]


def _points_from_form(form: Form) -> list[InjectionPoint]:
    base, query_pairs = _split_query(form.action)
    # For GET forms, inputs become query params; for POST, form body params.
    pairs = tuple(list(query_pairs) + list(form.inputs.items()))
    if not pairs:
        return []
    where = "query" if form.method == "GET" else "form"
    # Don't fuzz CSRF/hidden token or password fields as injection points.
    skip = {n for n in form.inputs if any(h in n.lower() for h in _CSRF_HINTS)}
    return [
        InjectionPoint(url=base, method=form.method, param=name, where=where, params=pairs)
        for name in form.inputs
        if name not in skip
    ]


async def crawl(ctx: ScanContext) -> None:
    """Populate ctx.pages / ctx.forms / ctx.injection_points (deep mode)."""
    cfg = ctx.config
    start = ctx.final_url or ctx.target
    seen: set[str] = set()
    points: dict[tuple, InjectionPoint] = {}
    queue: deque[tuple[str, int]] = deque([(start, 0)])

    while queue and len(ctx.pages) < cfg.max_pages:
        url, depth = queue.popleft()
        url = urldefrag(url)[0]
        if url in seen:
            continue
        seen.add(url)

        # Record any params on this URL itself.
        for p in _points_from_url(url):
            points.setdefault(p.dedup_key, p)

        resp = await ctx.fetch(url)
        if resp is None or "html" not in resp.headers.get("content-type", "").lower():
            continue
        ctx.pages.append(url)

        parser = _PageParser(url)
        try:
            parser.feed(resp.text)
        except Exception:
            continue

        for form in parser.forms:
            if _same_origin(form.action, start):
                ctx.forms.append(form)
                for p in _points_from_form(form):
                    points.setdefault(p.dedup_key, p)

        if depth < cfg.max_depth:
            for link in parser.links:
                link = urldefrag(link)[0]
                if link in seen or not _same_origin(link, start):
                    continue
                queue.append((link, depth + 1))
                for p in _points_from_url(link):
                    points.setdefault(p.dedup_key, p)

        if len(points) >= cfg.max_injection_points or ctx.budget_exceeded:
            break

    ctx.injection_points = list(points.values())[: cfg.max_injection_points]
