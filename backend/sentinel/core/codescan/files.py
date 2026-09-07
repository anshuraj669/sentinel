"""Risky *files*, as opposed to risky lines.

Some of the worst things in a repository are not a pattern on a line — they are
the mere presence of a file. A committed ``.env``, an ``id_rsa``, a database
dump or an editor backup of a config file hands an attacker credentials without
them needing to find a bug at all, and a line-based rule never sees them because
the interesting part is the filename.

Where the project is a git repository we only flag files git actually tracks: a
local ``.env`` that ``.gitignore`` already excludes is how it is supposed to
work, and reporting it would train people to ignore the scanner.

Offline and read-only — it stats and names files, and shells out to ``git`` only
to ask which paths are tracked.
"""
from __future__ import annotations

import os
import subprocess
from dataclasses import dataclass
from pathlib import Path

from ..models import Finding, Severity, make_finding

_SKIP_DIRS = {
    ".git", "node_modules", "vendor", ".venv", "venv", "env", "__pycache__",
    "dist", "build", "out", ".next", ".nuxt", "target", "coverage", ".cache",
}
_MAX_FILES = 20_000
# Directories that are typically served straight to the internet, where a
# stray file is not just committed but publicly downloadable.
_WEB_ROOTS = ("public/", "www/", "htdocs/", "web/", "static/", "dist/")


@dataclass(frozen=True)
class FileRule:
    id: str
    title: str
    severity: Severity
    category: str
    what_it_means: str
    recommendation: str

    def matches(self, name: str, rel: str) -> bool:  # pragma: no cover - overridden
        raise NotImplementedError


def _is_env_file(name: str, rel: str) -> bool:
    # .env, .env.local, .env.production — but not .env.example / .env.sample,
    # which are meant to be committed and hold no real values.
    if not name.startswith(".env"):
        return False
    return not name.endswith((".example", ".sample", ".template", ".dist"))


def _is_private_key(name: str, rel: str) -> bool:
    return (
        name in {"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"}
        or name.endswith((".pem", ".key", ".p12", ".pfx", ".jks", ".keystore"))
    )


def _is_credential_file(name: str, rel: str) -> bool:
    return name in {
        ".netrc", "_netrc", ".pgpass", ".htpasswd", ".npmrc", ".pypirc",
        "credentials", "kubeconfig", ".dockercfg", ".docker.json",
    } or rel.replace(os.sep, "/").endswith((".aws/credentials", ".ssh/config"))


def _is_database(name: str, rel: str) -> bool:
    return name.endswith((".sqlite", ".sqlite3", ".db", ".mdb", ".dump", ".bak"))


def _is_sql_dump(name: str, rel: str) -> bool:
    return name.endswith(".sql")


def _is_backup(name: str, rel: str) -> bool:
    return (
        name.endswith((".orig", ".rej", ".swp", ".swo", "~", ".save", ".old"))
        or name.endswith((".php.bak", ".config.bak"))
        or ".bak." in name
    )


def _is_history_file(name: str, rel: str) -> bool:
    return name in {".bash_history", ".zsh_history", ".python_history", ".mysql_history"}


_RULES: list[tuple[str, object, str, Severity, str, str, str]] = [
    (
        "file-env-committed", _is_env_file,
        "Environment file committed to the repository", Severity.CRITICAL, "Secrets",
        "A .env holds the live credentials for the app — database passwords, API "
        "keys, signing secrets. Committed, it is readable by everyone with repo "
        "access and stays recoverable from history forever.",
        "Delete it from the repository, add it to .gitignore, purge it from git "
        "history, and rotate every value it contained.",
    ),
    (
        "file-private-key", _is_private_key,
        "Private key or certificate file in the repository", Severity.CRITICAL, "Secrets",
        "A private key lets an attacker impersonate your servers, decrypt traffic, "
        "or log into machines that trust it.",
        "Remove the file, purge it from git history, and issue a replacement key "
        "before revoking the old one.",
    ),
    (
        "file-credentials", _is_credential_file,
        "Credential configuration file in the repository", Severity.HIGH, "Secrets",
        "These files store login tokens for package registries, cloud providers or "
        "clusters in plain text, and are a standard target once someone has the repo.",
        "Remove the file and keep credentials in the developer's home directory or a "
        "secrets manager, then rotate anything it held.",
    ),
    (
        "file-database", _is_database,
        "Database or backup file in the repository", Severity.HIGH, "Sensitive data",
        "A committed database usually contains real user records — emails, password "
        "hashes, sessions — which is a reportable data breach if the repo leaks.",
        "Remove it, add the pattern to .gitignore, and purge it from history. Use "
        "seed scripts or fixtures for development data.",
    ),
    (
        "file-sql-dump", _is_sql_dump,
        "SQL file in the repository", Severity.LOW, "Sensitive data",
        "Migrations are fine here, but a database *dump* committed by accident "
        "carries live production rows with it.",
        "Confirm this is schema/migration only. If it is a dump, remove it and purge "
        "it from history.",
    ),
    (
        "file-backup", _is_backup,
        "Editor or merge backup file", Severity.MEDIUM, "Sensitive data",
        "Backup copies keep the old contents of a file — often a config with the "
        "credentials that were since removed from the real one. On a web server they "
        "are frequently downloadable because the server won't execute them.",
        "Delete the file and add the pattern to .gitignore.",
    ),
    (
        "file-shell-history", _is_history_file,
        "Shell history file in the repository", Severity.MEDIUM, "Secrets",
        "Shell history routinely contains credentials typed on the command line — "
        "database passwords, tokens passed as flags, one-off curl calls.",
        "Delete the file and add it to .gitignore.",
    ),
]


def _tracked_files(root: Path) -> set[str] | None:
    """Paths git tracks, or None when this isn't a git repository."""
    try:
        proc = subprocess.run(
            ["git", "-C", str(root), "ls-files", "-z"],
            capture_output=True, timeout=60, check=False,
        )
    except (FileNotFoundError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    return {p for p in proc.stdout.decode("utf-8", "replace").split("\0") if p}


def scan_risky_files(root: str | Path) -> list[Finding]:
    root = Path(root).expanduser()
    if root.is_file():
        root = root.parent
    tracked = _tracked_files(root)

    findings: list[Finding] = []
    seen = 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS]
        for fn in filenames:
            seen += 1
            if seen > _MAX_FILES:
                return findings
            rel = os.path.relpath(Path(dirpath) / fn, root)
            relposix = rel.replace(os.sep, "/")
            # In a repo, only what git actually tracks is "in the repository".
            if tracked is not None and relposix not in tracked:
                continue
            name = fn.lower()
            try:
                size = (Path(dirpath) / fn).stat().st_size
            except OSError:
                size = -1
            for rid, matches, title, severity, category, what, fix in _RULES:
                if not matches(name, relposix):
                    continue
                sev = severity
                extra = ""
                if size == 0:
                    # An empty placeholder is a habit worth breaking, not a leak.
                    # Claiming it holds credentials when it holds nothing is the
                    # fastest way to lose the reader's trust in the whole report.
                    sev = Severity.LOW
                    extra = (" This file is currently empty, so nothing is exposed "
                             "yet — but the path is tracked, so whatever lands in it "
                             "later gets committed too.")
                if (size != 0 and relposix.startswith(_WEB_ROOTS)
                        and severity is not Severity.CRITICAL):
                    # Same file, worse exposure: anyone can just download it.
                    sev = Severity.CRITICAL if severity is Severity.HIGH else Severity.HIGH
                    extra = (" It also sits in a directory that is served to the web, "
                             "so it may be downloadable directly.")
                findings.append(make_finding(
                    check=f"code:{rid}",
                    title=title,
                    severity=sev,
                    category=category,
                    what_it_means=what + extra,
                    recommendation=fix,
                    evidence=relposix,
                    location=relposix,
                ))
                break  # one finding per file: the first (most specific) rule wins
    return findings
