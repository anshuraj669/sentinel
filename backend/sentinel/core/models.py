"""Data models shared across the scanner, API and CLI."""
from __future__ import annotations

import hashlib
from datetime import datetime
from enum import Enum

from pydantic import BaseModel, Field


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def weight(self) -> int:
        """How many points this severity removes from the 0-100 score."""
        return {
            "critical": 35,
            "high": 18,
            "medium": 9,
            "low": 3,
            "info": 0,
        }[self.value]

    @property
    def rank(self) -> int:
        """Sort order, highest severity first when reversed."""
        return ["info", "low", "medium", "high", "critical"].index(self.value)


class Finding(BaseModel):
    """A single security issue, written for a non-technical reader."""

    id: str
    check: str
    title: str
    severity: Severity
    category: str
    # Plain-language explanation aimed at a small-business owner.
    what_it_means: str
    # Concrete, copy-pasteable-ish remediation guidance.
    recommendation: str
    # Optional technical detail for whoever fixes it.
    evidence: str | None = None
    location: str | None = None
    references: list[str] = Field(default_factory=list)
    # Compliance framework tags (OWASP Top 10, PCI-DSS, CIS), e.g.
    # "OWASP A05:2021 — Security Misconfiguration". Filled in centrally after a
    # scan by `core.compliance.annotate` so reports can speak auditors' language.
    compliance: list[str] = Field(default_factory=list)


def make_finding(
    *,
    check: str,
    title: str,
    severity: Severity,
    category: str,
    what_it_means: str,
    recommendation: str,
    evidence: str | None = None,
    location: str | None = None,
    references: list[str] | None = None,
    compliance: list[str] | None = None,
) -> Finding:
    key = f"{check}|{title}|{location or ''}"
    fid = f"{check}-{hashlib.sha1(key.encode()).hexdigest()[:8]}"
    return Finding(
        id=fid,
        check=check,
        title=title,
        severity=severity,
        category=category,
        what_it_means=what_it_means,
        recommendation=recommendation,
        evidence=evidence,
        location=location,
        references=references or [],
        compliance=compliance or [],
    )


class CheckOutcome(BaseModel):
    """Result of running one check, including failures."""

    check: str
    name: str
    findings: list[Finding] = Field(default_factory=list)
    error: str | None = None
    skipped: bool = False


class ScanResult(BaseModel):
    target: str
    final_url: str | None = None
    reachable: bool = True
    profile: str = "standard"
    pages_scanned: int = 0
    params_tested: int = 0
    requests_made: int = 0
    budget_exceeded: bool = False
    started_at: datetime
    finished_at: datetime
    duration_seconds: float
    score: int
    grade: str
    headline: str
    findings: list[Finding] = Field(default_factory=list)
    summary: dict[str, int] = Field(default_factory=dict)
    checks_run: list[str] = Field(default_factory=list)
    checks_with_errors: list[str] = Field(default_factory=list)
