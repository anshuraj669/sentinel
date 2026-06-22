"""Tests for the added features: compliance tags, dependency & git-history
scanning, and the offline helpers of the DNS/email, subdomain and TLS checks."""
import subprocess
from pathlib import Path

import pytest

from sentinel.core import compliance
from sentinel.core.checks.dns_email import _apex, _is_ip
from sentinel.core.checks.subdomains import _risky
from sentinel.core.checks.tls import _cipher_is_weak
from sentinel.core.codescan import scan_code
from sentinel.core.codescan.advisories import Advisory, is_vulnerable, normalize_name
from sentinel.core.codescan.deps import scan_dependencies
from sentinel.core.codescan.githistory import scan_git_history
from sentinel.core.models import Severity, make_finding


def _write(base: Path, rel: str, content: str) -> None:
    p = base / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content)


# ---- #10 compliance ----------------------------------------------------------

def test_compliance_tags_by_check_and_category():
    assert any("A02" in t for t in compliance.tags_for("tls", "Encryption"))
    assert any("A03" in t for t in compliance.tags_for("sqli", "Injection"))
    # code findings have a prefixed check id; fall back to category
    assert any("A06" in t for t in compliance.tags_for("code:dependencies", "Vulnerable dependency"))
    assert any("A02" in t for t in compliance.tags_for("git-history:aws-access-key", "Secrets"))
    assert compliance.tags_for("unknown-check", "Unknown") == []


def test_annotate_fills_findings_in_place():
    f = make_finding(check="security-headers", title="x", severity=Severity.LOW,
                     category="Hardening", what_it_means="", recommendation="")
    assert f.compliance == []
    compliance.annotate([f])
    assert f.compliance and any("OWASP" in t for t in f.compliance)


# ---- #8 dependency / SBOM scanning ------------------------------------------

def test_advisory_version_ranges():
    adv = Advisory("npm", "ws", (("8.0.0", "8.17.1"), (None, "7.5.10")),
                   "CVE-X", Severity.HIGH, "", "")
    assert is_vulnerable("7.5.9", adv)       # below the 7.x fix
    assert not is_vulnerable("7.5.10", adv)  # exactly the fix → safe
    assert is_vulnerable("8.5.0", adv)       # inside the 8.x range
    assert not is_vulnerable("8.17.1", adv)  # fixed
    assert not is_vulnerable("9.0.0", adv)   # newer than any range


def test_normalize_pypi_name():
    assert normalize_name("PyPI", "Flask_Login") == "flask-login"
    assert normalize_name("npm", "Lodash") == "lodash"


def test_scan_dependencies_flags_known_vulns(tmp_path):
    _write(tmp_path, "requirements.txt", "requests==2.20.0\nflask==2.2.5\n# comment\n")
    _write(tmp_path, "front/package-lock.json",
           '{"packages": {"node_modules/lodash": {"version": "4.17.20"},'
           ' "node_modules/safe": {"version": "1.0.0"}}}')
    _write(tmp_path, "composer.lock",
           '{"packages": [{"name": "guzzlehttp/guzzle", "version": "7.4.0"}]}')

    findings = scan_dependencies(tmp_path)
    titles = " ".join(f.title for f in findings)
    assert "requests 2.20.0" in titles       # < 2.31.0 → vulnerable
    assert "flask" not in titles.lower()      # 2.2.5 is the fixed version → safe
    assert "lodash 4.17.20" in titles         # < 4.17.21 → vulnerable
    assert "guzzlehttp/guzzle 7.4.0" in titles
    for f in findings:
        assert f.category == "Vulnerable dependency"


def test_scan_dependencies_ignores_unpinned_ranges(tmp_path):
    _write(tmp_path, "requirements.txt", "requests>=2.0\nrequests~=2.1\n")
    assert scan_dependencies(tmp_path) == []


def test_code_scan_includes_dependency_findings(tmp_path):
    _write(tmp_path, "requirements.txt", "requests==2.20.0\n")
    result = scan_code(tmp_path)
    assert any(f.check == "code:dependencies" for f in result.findings)
    # compliance tags flow through the code scanner too
    dep = next(f for f in result.findings if f.check == "code:dependencies")
    assert any("A06" in t for t in dep.compliance)


# ---- #9 git-history secret scan ---------------------------------------------

def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(repo), *args], check=True,
                   capture_output=True)


@pytest.mark.skipif(
    subprocess.run(["git", "--version"], capture_output=True).returncode != 0,
    reason="git not available",
)
def test_git_history_finds_deleted_secret(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q")
    _git(repo, "config", "user.email", "t@example.com")
    _git(repo, "config", "user.name", "Test")
    _git(repo, "config", "commit.gpgsign", "false")

    # Commit a file containing an AWS key, then delete it in a later commit.
    (repo / "config.py").write_text("AWS_KEY = 'AKIAIOSFODNN7EXAMPLE'\n")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "add config")
    (repo / "config.py").write_text("AWS_KEY = os.environ['AWS_KEY']\n")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "remove secret")

    findings = scan_git_history(repo)
    assert any("aws-access-key" in f.check for f in findings)
    secret_finding = next(f for f in findings if "aws-access-key" in f.check)
    # the secret value itself must be redacted in evidence
    assert "AKIAIOSFODNN7EXAMPLE" not in (secret_finding.evidence or "")
    assert "git history" in (secret_finding.location or "")


def test_git_history_noop_outside_repo(tmp_path):
    assert scan_git_history(tmp_path) == []


# ---- offline helpers of network checks --------------------------------------

def test_dns_email_apex_strips_www():
    assert _apex("www.example.com") == "example.com"
    assert _apex("shop.example.com") == "shop.example.com"
    assert _is_ip("203.0.113.5") and not _is_ip("example.com")


def test_subdomain_risky_detection():
    assert _risky("staging.example.com", "example.com")
    assert _risky("admin.example.com", "example.com")
    assert not _risky("www.example.com", "example.com")


def test_weak_cipher_detection():
    assert _cipher_is_weak("ECDHE-RSA-RC4-SHA", 128)
    assert _cipher_is_weak("DES-CBC3-SHA", 112)      # 3DES name token
    assert _cipher_is_weak("AES128-SHA", 64)         # too few bits
    assert not _cipher_is_weak("ECDHE-RSA-AES128-GCM-SHA256", 128)
