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
from ..models import Finding, make_finding
from ..scoring import compute_score, grade_for, summarize
from .deps import scan_dependencies
from .githistory import scan_git_history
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


def _rule_applies(rule: Rule, basename: str) -> bool:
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


def scan_code(root: str | Path) -> CodeScanResult:
    """Scan a local directory (or single file) and return findings."""
    root = Path(root).expanduser()
    if not root.exists():
        raise ValueError(f"Path does not exist: {root}")

    started = datetime.now(timezone.utc)
    t0 = time.monotonic()

    findings: list[Finding] = []
    per_rule: dict[str, int] = defaultdict(int)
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
                if path.stat().st_size > MAX_FILE_BYTES:
                    files_skipped += 1
                    continue
                raw = path.read_bytes()
            except OSError:
                files_skipped += 1
                continue
            if b"\x00" in raw[:1024]:  # looks binary
                files_skipped += 1
                continue

            applicable = [r for r in RULES if _rule_applies(r, name)]
            if not applicable:
                files_skipped += 1
                continue

            files_scanned += 1
            rel = os.path.relpath(path, base)
            text = raw.decode("utf-8", "replace")

            for lineno, line in enumerate(text.splitlines(), start=1):
                if len(line) > MAX_LINE_LEN:
                    continue
                lines_scanned += 1
                for rule in applicable:
                    if per_rule[rule.id] >= MAX_PER_RULE:
                        continue
                    if rule.negative and rule.negative.search(line):
                        continue
                    m = rule.pattern.search(line)
                    if not m:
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
                    if len(findings) >= MAX_FINDINGS:
                        truncated = True
                        break
                if truncated:
                    break
            if truncated:
                break
        if truncated:
            break

    # Dependency / SBOM scan (known-vulnerable pinned packages) and git-history
    # secret scan — both offline and read-only, complementing the line scanner.
    if not truncated:
        try:
            findings.extend(scan_dependencies(root))
        except Exception:
            pass
        try:
            findings.extend(scan_git_history(root))
        except Exception:
            pass
        if len(findings) > MAX_FINDINGS:
            findings = findings[:MAX_FINDINGS]
            truncated = True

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
    )
