"""Models describing where user input can be injected into a site."""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class InjectionPoint:
    """One testable parameter (a query-string or form field)."""

    url: str  # request URL WITHOUT the query string (query lives in `params`)
    method: str  # "GET" | "POST"
    param: str  # the parameter name under test
    where: str  # "query" | "form"
    # All parameters at this point with their baseline values, stored as a sorted
    # tuple so the dataclass stays hashable and de-duplicates cleanly.
    params: tuple[tuple[str, str], ...]

    def baseline(self) -> dict[str, str]:
        return dict(self.params)

    @property
    def baseline_value(self) -> str:
        return dict(self.params).get(self.param, "")

    @property
    def dedup_key(self) -> tuple[str, str, str, str]:
        return (self.method, self.url, self.param, self.where)


@dataclass
class Form:
    action: str
    method: str  # "GET" | "POST"
    inputs: dict[str, str]
    has_password: bool = False
    has_csrf_token: bool = False
    source_page: str = ""
