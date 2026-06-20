"""Unit tests for the framework-agnostic logic (no network)."""
import pytest

from sentinel.core.checks.cookies import _parse_cookie
from sentinel.core.models import Severity, make_finding
from sentinel.core.scanner import normalize_url
from sentinel.core.scoring import compute_score, grade_for, summarize


def test_normalize_url_adds_scheme():
    assert normalize_url("example.com") == "https://example.com"
    assert normalize_url("http://example.com") == "http://example.com"
    assert normalize_url("  example.com  ") == "https://example.com"


def test_normalize_url_rejects_empty():
    with pytest.raises(ValueError):
        normalize_url("")


def test_severity_weights_descend():
    weights = [s.weight for s in Severity]
    assert weights == sorted(weights, reverse=True)
    assert Severity.INFO.weight == 0


def test_compute_score_and_grade():
    findings = [
        make_finding(check="c", title="a", severity=Severity.HIGH,
                     category="x", what_it_means="", recommendation=""),
        make_finding(check="c", title="b", severity=Severity.LOW,
                     category="x", what_it_means="", recommendation=""),
    ]
    score = compute_score(findings)
    assert score == 100 - 18 - 3  # 79
    assert grade_for(score) == "C"  # B starts at 80
    assert grade_for(100) == "A"
    assert grade_for(0) == "F"


def test_summarize_counts_by_severity():
    findings = [
        make_finding(check="c", title=str(i), severity=Severity.MEDIUM,
                     category="x", what_it_means="", recommendation="")
        for i in range(3)
    ]
    summary = summarize(findings)
    assert summary["medium"] == 3
    assert summary["critical"] == 0


def test_make_finding_is_deterministic():
    a = make_finding(check="c", title="t", severity=Severity.LOW,
                     category="x", what_it_means="", recommendation="", location="/p")
    b = make_finding(check="c", title="t", severity=Severity.LOW,
                     category="x", what_it_means="", recommendation="", location="/p")
    assert a.id == b.id


def test_parse_cookie_flags():
    name, attrs = _parse_cookie("sid=abc; Secure; HttpOnly; SameSite=Lax")
    assert name == "sid"
    assert "secure" in attrs and "httponly" in attrs
    assert attrs["samesite"] == "Lax"

    name2, attrs2 = _parse_cookie("plain=1")
    assert name2 == "plain"
    assert "secure" not in attrs2
