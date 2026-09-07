"""Local codebase scanner (static analysis).

Walks a directory, matches each source line against the rule set, and returns a
``CodeScanResult`` of findings with fix suggestions. Read-only and offline — it
never executes the code or makes network calls.
"""
from __future__ import annotations

import os
import time
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

from pydantic import BaseModel, Field

from ..compliance import annotate as annotate_compliance
from ..models import Finding, Severity, make_finding
from ..scoring import compute_score, grade_for, summarize
from .deps import scan_dependencies
from .githistory import scan_git_history
from .files import scan_risky_files
from .rules import RULES, Rule

# Directories that are never source code worth scanning.
SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "vendor", ".venv", "venv", "env",
    "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache", ".idea", ".vscode",
    "dist", "build", "out", ".next", ".nuxt", "target", "coverage", ".cache",
    "bootstrap/cache",
}
# Binary / generated / lock files we shouldn't lint.
SKIP_EXT = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".svg", ".bmp", ".pdf",
    ".woff", ".woff2", ".ttf", ".eot", ".otf", ".zip", ".gz", ".tar", ".rar",
    ".7z", ".jar", ".war", ".class", ".pyc", ".pyo", ".so", ".dll", ".dylib",
    ".exe", ".bin", ".mp3", ".mp4", ".mov", ".avi", ".wasm", ".map", ".min.js",
    ".min.css", ".lock",
}
SKIP_FILES = {
    "package-lock.json", "composer.lock", "yarn.lock", "pnpm-lock.yaml",
    "poetry.lock", "Pipfile.lock", "composer.phar",
}

MAX_FILE_BYTES = 1_500_000
MAX_LINE_LEN = 2000
MAX_FINDINGS = 1000
MAX_PER_RULE = 100

# A CLI deep scan is expected to walk the whole project and report everything it
# can justify, so the caps exist only to stop a pathological repository eating
# all the memory — not to keep the report short.
DEEP_MAX_FILE_BYTES = 8_000_000
DEEP_MAX_FINDINGS = 25_000
DEEP_MAX_PER_RULE = 2_000


class CodeScanResult(BaseModel):
    root: str
    files_scanned: int = 0
    files_skipped: int = 0
    lines_scanned: int = 0
    started_at: datetime
    finished_at: datetime
    duration_seconds: float
    score: int
    grade: str
    headline: str
    findings: list[Finding] = Field(default_factory=list)
    summary: dict[str, int] = Field(default_factory=dict)
    truncated: bool = False
    deep: bool = False
    rules_run: int = 0
    # rule id -> occurrences found beyond the per-rule cap. Reported rather than
    # dropped silently: a scan that quietly stopped counting is worse than one
    # that says it stopped.
    suppressed: dict[str, int] = Field(default_factory=dict)


def _rule_applies(rule: Rule, basename: str, relpath: str) -> bool:
    # Path-scoped rules (CI workflows, k8s manifests) only ever apply there.
    if rule.path_re is not None and not rule.path_re.search(relpath):
        return False
    if rule.filenames and any(basename.startswith(f) for f in rule.filenames):
        return True
    if rule.extensions:
        return basename.endswith(rule.extensions)
    return not rule.filenames  # extension/file-agnostic rule


def _evidence(line: str, matched: str, redact: bool) -> str:
    ev = line.strip()[:200]
    if redact and matched:
        mask = (matched[:4] + "…redacted…") if len(matched) > 4 else "…redacted…"
        ev = ev.replace(matched, mask)
    return ev


def _headline(score: int, summary: dict[str, int]) -> str:
    crit, high = summary.get("critical", 0), summary.get("high", 0)
    if crit:
        return (f"Urgent: {crit} critical issue{'s' if crit != 1 else ''} in your code "
                "(e.g. exposed secrets or code execution). Fix these first.")
    if high:
        return (f"{high} high-severity issue{'s' if high != 1 else ''} found in your "
                "code. Worth fixing soon.")
    if score >= 90:
        return "Looking good — only minor hardening suggestions in your code."
    return "A few code weaknesses found. None critical, but worth tidying up."


def _dedupe(findings: list[Finding]) -> list[Finding]:
    """Drop line findings already covered by a whole-file finding.

    A committed ``id_rsa`` otherwise gets reported twice — once by the filename
    check and once by the line rule that matched the key header inside it — which
    reads as the scanner repeating itself and doubles the score penalty for a
    single problem. Only that exact overlap is collapsed: two different rules
    matching two different lines are two real findings, and a git-history hit is
    a genuinely separate problem ("still recoverable from history") with a
    different fix, so both are left alone.
    """
    covered = {
        ((f.location or "").split(":")[0], f.category)
        for f in findings
        if f.check.startswith("code:file-")
    }
    if not covered:
        return findings

    out: list[Finding] = []
    for f in findings:
        loc = f.location or ""
        is_file_rule = f.check.startswith("code:file-")
        from_history = f.check.startswith("code:githistory") or loc.startswith("git history")
        if not is_file_rule and not from_history and (loc.split(":")[0], f.category) in covered:
            continue
        out.append(f)
    return out


def scan_code(root: str | Path, *, deep: bool = False) -> CodeScanResult:
    """Scan a local directory (or single file) and return findings.

    ``deep`` is what the CLI runs: it keeps walking the entire project and
    reports every occurrence it can justify, where the default profile (used by
    the web API, which has a request to answer) stops at the smaller caps.
    """
    root = Path(root).expanduser()
    if not root.exists():
        raise ValueError(f"Path does not exist: {root}")

    max_bytes = DEEP_MAX_FILE_BYTES if deep else MAX_FILE_BYTES
    max_findings = DEEP_MAX_FINDINGS if deep else MAX_FINDINGS
    max_per_rule = DEEP_MAX_PER_RULE if deep else MAX_PER_RULE

    started = datetime.now(timezone.utc)
    t0 = time.monotonic()

    findings: list[Finding] = []
    per_rule: dict[str, int] = defaultdict(int)
    suppressed: dict[str, int] = defaultdict(int)
    files_scanned = files_skipped = lines_scanned = 0
    truncated = False

    if root.is_file():
        walk = [(str(root.parent), [], [root.name])]
        base = root.parent
    else:
        walk = os.walk(root)
        base = root

    for dirpath, dirnames, filenames in walk:
        # Prune skipped directories in place so we don't descend into them.
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]

        for fn in filenames:
            path = Path(dirpath) / fn
            name = fn.lower()
            ext = path.suffix.lower()

            if fn in SKIP_FILES or ext in SKIP_EXT or name.endswith((".min.js", ".min.css")):
                files_skipped += 1
                continue
            try:
                if path.stat().st_size > max_bytes:
                    files_skipped += 1
                    continue
                raw = path.read_bytes()
            except OSError:
                files_skipped += 1
                continue
            if b"\x00" in raw[:1024]:  # looks binary
                files_skipped += 1
                continue

            rel = os.path.relpath(path, base)
            relposix = rel.replace(os.sep, "/")

            applicable = [r for r in RULES if _rule_applies(r, name, relposix)]
            if not applicable:
                files_skipped += 1
                continue

            files_scanned += 1
            text = raw.decode("utf-8", "replace")

            for lineno, line in enumerate(text.splitlines(), start=1):
                if len(line) > MAX_LINE_LEN:
                    continue
                lines_scanned += 1
                for rule in applicable:
                    if rule.negative and rule.negative.search(line):
                        continue
                    m = rule.pattern.search(line)
                    if not m:
                        continue
                    # Over a cap we keep counting but stop recording. The walk
                    # itself must not stop: bailing out here used to abandon the
                    # rest of the project *and* skip the dependency and
                    # git-history scans, so a noisy rule could hide a critical
                    # finding elsewhere in the repo.
                    if per_rule[rule.id] >= max_per_rule or len(findings) >= max_findings:
                        suppressed[rule.id] += 1
                        truncated = True
                        continue
                    per_rule[rule.id] += 1
                    findings.append(make_finding(
                        check=f"code:{rule.id}",
                        title=rule.title,
                        severity=rule.severity,
                        category=rule.category,
                        what_it_means=rule.what_it_means,
                        recommendation=rule.recommendation,
                        evidence=_evidence(line, m.group(0), rule.redact),
                        location=f"{rel}:{lineno}",
                        references=list(rule.references),
                    ))

    # Dependency / SBOM scan (known-vulnerable pinned packages), risky-file
    # detection and the git-history secret scan — all offline and read-only,
    # complementing the line scanner. These run whatever the line scanner found:
    # a vulnerable dependency or a leaked key in history is exactly the kind of
    # thing that must not be dropped because some rule was noisy.
    for extra in (scan_dependencies, scan_risky_files, scan_git_history):
        try:
            findings.extend(extra(root))
        except Exception:
            pass
    if len(findings) > max_findings:
        findings = findings[:max_findings]
        truncated = True

    findings = _dedupe(findings)

    # Cross-reference each finding to OWASP/PCI-DSS/CIS controls.
    annotate_compliance(findings)

    findings.sort(key=lambda f: (-f.severity.rank, f.category, f.location or ""))
    score = compute_score(findings)
    summary = summarize(findings)
    finished = datetime.now(timezone.utc)

    return CodeScanResult(
        root=str(root),
        files_scanned=files_scanned,
        files_skipped=files_skipped,
        lines_scanned=lines_scanned,
        started_at=started,
        finished_at=finished,
        duration_seconds=round(time.monotonic() - t0, 2),
        score=score,
        grade=grade_for(score),
        headline=_headline(score, summary),
        findings=findings,
        summary=summary,
        truncated=truncated,
        deep=deep,
        rules_run=len(RULES),
        suppressed=dict(suppressed),
    )
