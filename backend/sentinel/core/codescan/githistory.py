"""Scan a repository's *git history* for committed secrets.

The working-tree scanner only sees the current files — but a secret that was
committed and later deleted still lives forever in git history, where anyone with
the repo can recover it. This module walks every blob reachable from any branch
or tag and runs the secret-detection rules over them, so an API key that was
"removed in the next commit" is still surfaced.

It shells out to ``git`` (read-only: ``rev-list`` / ``cat-file``); no network and
no history rewriting. If ``git`` isn't available or the path isn't a repo, it
quietly returns nothing.
"""
from __future__ import annotations

import subprocess
from pathlib import Path

from ..models import Finding, make_finding
from .rules import RULES

# Reuse the secret-detection rules (those that redact their match).
_SECRET_RULES = [r for r in RULES if r.redact]

_MAX_BLOBS = 2000          # cap history breadth for performance
_MAX_BLOB_BYTES = 1_000_000
_MAX_FINDINGS = 100
_SKIP_SUFFIXES = (
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".svg", ".pdf", ".zip",
    ".gz", ".tar", ".woff", ".woff2", ".ttf", ".mp4", ".mp3", ".min.js", ".lock",
)


def _git(root: Path, *args: str) -> subprocess.CompletedProcess | None:
    try:
        return subprocess.run(
            ["git", "-C", str(root), *args],
            capture_output=True, timeout=60, check=False,
        )
    except (FileNotFoundError, subprocess.SubprocessError):
        return None


def _is_repo(root: Path) -> bool:
    proc = _git(root, "rev-parse", "--is-inside-work-tree")
    return bool(proc and proc.returncode == 0 and proc.stdout.strip() == b"true")


def _blob_list(root: Path) -> list[tuple[str, str]]:
    """(sha, path) for every blob reachable from any ref, deduped by sha."""
    proc = _git(root, "rev-list", "--all", "--objects")
    if not proc or proc.returncode != 0:
        return []
    seen: set[str] = set()
    blobs: list[tuple[str, str]] = []
    for raw in proc.stdout.decode("utf-8", "replace").splitlines():
        parts = raw.split(" ", 1)
        if len(parts) != 2:
            continue  # commits/trees have no path
        sha, path = parts[0], parts[1]
        if sha in seen or path.lower().endswith(_SKIP_SUFFIXES):
            continue
        seen.add(sha)
        blobs.append((sha, path))
        if len(blobs) >= _MAX_BLOBS:
            break
    return blobs


def scan_git_history(root: str | Path) -> list[Finding]:
    """Return findings for secrets found anywhere in the repo's git history."""
    root = Path(root).expanduser()
    if not root.is_dir() or not _SECRET_RULES or not _is_repo(root):
        return []
    blobs = _blob_list(root)
    if not blobs:
        return []
    paths = {sha: path for sha, path in blobs}

    proc = subprocess.Popen(
        ["git", "-C", str(root), "cat-file", "--batch"],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
    )
    assert proc.stdin and proc.stdout
    try:
        proc.stdin.write(("\n".join(sha for sha, _ in blobs) + "\n").encode())
        proc.stdin.close()
    except BrokenPipeError:
        return []

    findings: list[Finding] = []
    seen_secret: set[tuple[str, str]] = set()
    out = proc.stdout
    while len(findings) < _MAX_FINDINGS:
        header = out.readline()
        if not header:
            break
        parts = header.split()
        if len(parts) != 3:
            continue  # "<sha> missing"
        sha, typ, size = parts[0].decode(), parts[1].decode(), int(parts[2])
        content = out.read(size)
        out.read(1)  # trailing newline
        if typ != "blob" or size > _MAX_BLOB_BYTES or b"\x00" in content[:1024]:
            continue
        path = paths.get(sha, "(history)")
        text = content.decode("utf-8", "replace")
        for line in text.splitlines():
            if len(line) > 2000:
                continue
            for rule in _SECRET_RULES:
                if rule.negative and rule.negative.search(line):
                    continue
                m = rule.pattern.search(line)
                if not m:
                    continue
                secret = m.group(0)
                key = (rule.id, secret)
                if key in seen_secret:
                    continue
                seen_secret.add(key)
                masked = (secret[:4] + "…redacted…") if len(secret) > 4 else "…redacted…"
                findings.append(make_finding(
                    check=f"git-history:{rule.id}",
                    title=f"{rule.title} — found in git history",
                    severity=rule.severity,
                    category=rule.category,
                    what_it_means=(
                        "A secret was committed to this repository's history at some "
                        "point. Even if it's been deleted from the current files, anyone "
                        "with the repo can recover it from history — so it must be "
                        "treated as compromised."
                    ),
                    recommendation=(
                        "Rotate this credential now (assume it's leaked). Then purge it "
                        "from history with git filter-repo or BFG and force-push, and "
                        "keep secrets out of git going forward."
                    ),
                    evidence=f"{masked} in {path}",
                    location=f"git history: {path}",
                    references=list(rule.references),
                ))
                if len(findings) >= _MAX_FINDINGS:
                    break
            if len(findings) >= _MAX_FINDINGS:
                break
    try:
        proc.stdout.close()
        proc.wait(timeout=5)
    except subprocess.SubprocessError:
        proc.kill()
    return findings
