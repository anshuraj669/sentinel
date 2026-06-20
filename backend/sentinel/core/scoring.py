"""Turn a list of findings into a 0-100 score, a letter grade and a headline."""
from __future__ import annotations

from .models import Finding, Severity


def compute_score(findings: list[Finding]) -> int:
    score = 100
    for f in findings:
        score -= f.severity.weight
    return max(0, min(100, score))


def grade_for(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 55:
        return "D"
    return "F"


def summarize(findings: list[Finding]) -> dict[str, int]:
    summary = {s.value: 0 for s in Severity}
    for f in findings:
        summary[f.severity.value] += 1
    return summary


def headline(score: int, summary: dict[str, int]) -> str:
    crit = summary.get("critical", 0)
    high = summary.get("high", 0)
    if crit:
        return (
            f"Urgent: {crit} critical issue{'s' if crit != 1 else ''} could let "
            "attackers harm your site or customers. Fix these first."
        )
    if high:
        return (
            f"{high} important issue{'s' if high != 1 else ''} found that put your "
            "site at real risk. Worth fixing soon."
        )
    if score >= 90:
        return "Looking good — only minor hardening suggestions remain."
    return "A few weaknesses found. None are critical, but tidying them up helps."
