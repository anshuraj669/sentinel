"""Shared state passed to every check during a scan."""
from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from urllib.parse import urlparse

import httpx

from .injection import Form, InjectionPoint


@dataclass
class ScanConfig:
    """Tunables for how deep/aggressive a scan goes."""

    profile: str = "standard"  # "standard" | "deep"
    max_pages: int = 25  # crawler page cap (deep only)
    max_depth: int = 2  # crawler link depth (deep only)
    max_injection_points: int = 50  # cap discovered params to test
    max_requests: int = 1500  # hard budget — politeness / anti-DoS guard
    concurrency: int = 8  # simultaneous in-flight requests
    request_delay: float = 0.0  # optional politeness delay per request (seconds)

    @property
    def is_deep(self) -> bool:
        return self.profile == "deep"


class ScanContext:
    """Holds the HTTP client, the fetched homepage, crawl results and config.

    Checks reuse `home_response`/`home_text` instead of re-fetching, use
    `fetch()`/`send()` for extra probes (which are rate-limited and counted
    against the request budget), and read `injection_points`/`forms` to know
    where to test.
    """

    def __init__(
        self,
        target: str,
        client: httpx.AsyncClient,
        config: ScanConfig | None = None,
    ) -> None:
        self.target = target
        self.client = client
        self.config = config or ScanConfig()

        self.home_response: httpx.Response | None = None
        self.home_text: str = ""
        self.final_url: str = target

        parsed = urlparse(target)
        self.scheme = parsed.scheme or "https"
        self.host = parsed.netloc
        self.hostname = parsed.hostname or ""
        self.port = parsed.port
        self.is_https = self.scheme == "https"

        # Populated by the crawler (deep mode) or seeded from the homepage URL.
        self.injection_points: list[InjectionPoint] = []
        self.forms: list[Form] = []
        self.pages: list[str] = []

        self._sem = asyncio.Semaphore(self.config.concurrency)
        self._requests = 0
        self.budget_exceeded = False

    @property
    def base_url(self) -> str:
        return f"{self.scheme}://{self.host}"

    @property
    def requests_made(self) -> int:
        return self._requests

    async def request(self, method: str, url: str, **kwargs) -> httpx.Response | None:
        """Rate-limited, budgeted, error-swallowing HTTP request."""
        if self._requests >= self.config.max_requests:
            self.budget_exceeded = True
            return None
        async with self._sem:
            self._requests += 1
            if self.config.request_delay:
                await asyncio.sleep(self.config.request_delay)
            try:
                return await self.client.request(method, url, **kwargs)
            except Exception:
                return None

    async def fetch(self, path_or_url: str, **kwargs) -> httpx.Response | None:
        """GET helper accepting a path or absolute URL."""
        if path_or_url.startswith(("http://", "https://")):
            url = path_or_url
        else:
            url = self.base_url.rstrip("/") + "/" + path_or_url.lstrip("/")
        return await self.request("GET", url, **kwargs)

    async def send(
        self, point: InjectionPoint, payload: str, *, follow_redirects: bool = True
    ) -> httpx.Response | None:
        """Send `payload` in `point`'s parameter, keeping other params at baseline."""
        values = point.baseline()
        values[point.param] = payload
        if point.method == "POST":
            return await self.request(
                "POST", point.url, data=values, follow_redirects=follow_redirects
            )
        return await self.request(
            "GET", point.url, params=values, follow_redirects=follow_redirects
        )
