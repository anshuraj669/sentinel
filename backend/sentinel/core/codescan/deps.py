"""Dependency / SBOM scanning for the offline code scanner.

Parses lockfiles and manifests (``requirements.txt``, ``Pipfile.lock``,
``package-lock.json``, ``package.json`` exact pins, ``composer.lock``) for the
*resolved* versions of third-party packages, then flags any that match the
bundled advisory snapshot in ``advisories.py``. Entirely offline and read-only —
it parses files, never installs or runs anything.

Only versions we can pin exactly are evaluated, so a finding means "this exact
version is known-vulnerable", not "a range that might be". Unpinned ranges
(``^1.2.3``, ``>=1.0``) are skipped to avoid false positives.
"""
from __future__ import annotations

import json
import re
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path

from ..models import Finding, make_finding
from .advisories import ADVISORIES, Advisory, is_vulnerable, normalize_name

# Directories never worth descending into for manifests.
_SKIP_DIRS = {
    ".git", "node_modules", "vendor", ".venv", "venv", "env", "__pycache__",
    "dist", "build", "out", ".next", ".nuxt", "target", "coverage", ".cache",
}
_EXACT_RE = re.compile(r"^\d+(\.\d+)*$")  # a fully pinned, non-range version
_MAX_DEPS = 5000


@dataclass(frozen=True)
class Dependency:
    ecosystem: str
    name: str
    version: str
    source: str  # relative manifest path


def _adv_index() -> dict[tuple[str, str], list[Advisory]]:
    idx: dict[tuple[str, str], list[Advisory]] = defaultdict(list)
    for adv in ADVISORIES:
        idx[(adv.ecosystem, adv.package)].append(adv)
    return idx


# ---- per-format parsers ------------------------------------------------------

def _parse_requirements(text: str) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        line = line.split(";", 1)[0].strip()  # drop env markers
        m = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*===?\s*([^\s,]+)$", line)
        if m and _EXACT_RE.match(m.group(2).lstrip("vV")):
            out.append((m.group(1), m.group(2)))
    return out


def _parse_pipfile_lock(text: str) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    try:
        data = json.loads(text)
    except ValueError:
        return out
    for section in ("default", "develop"):
        for name, info in (data.get(section) or {}).items():
            ver = (info or {}).get("version", "")
            ver = ver.lstrip("=")
            if _EXACT_RE.match(ver):
                out.append((name, ver))
    return out


def _parse_package_lock(text: str) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    try:
        data = json.loads(text)
    except ValueError:
        return out
    # npm lockfile v2/v3: a flat "packages" map keyed by install path.
    pkgs = data.get("packages")
    if isinstance(pkgs, dict):
        for path, info in pkgs.items():
            if not path or "node_modules/" not in path:
                continue
            name = path.split("node_modules/")[-1]
            ver = (info or {}).get("version")
            if name and isinstance(ver, str):
                out.append((name, ver))
    # v1: nested "dependencies".
    def walk(deps):
        for name, info in (deps or {}).items():
            ver = (info or {}).get("version")
            if isinstance(ver, str):
                out.append((name, ver))
            walk((info or {}).get("dependencies"))
    if not pkgs:
        walk(data.get("dependencies"))
    return out


def _parse_package_json(text: str) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    try:
        data = json.loads(text)
    except ValueError:
        return out
    for section in ("dependencies", "devDependencies", "optionalDependencies"):
        for name, spec in (data.get(section) or {}).items():
            if isinstance(spec, str) and _EXACT_RE.match(spec.strip().lstrip("vV=")):
                out.append((name, spec.strip()))
    return out


def _parse_composer_lock(text: str) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    try:
        data = json.loads(text)
    except ValueError:
        return out
    for section in ("packages", "packages-dev"):
        for pkg in (data.get(section) or []):
            name, ver = pkg.get("name"), pkg.get("version")
            if name and isinstance(ver, str):
                out.append((name, ver.lstrip("vV")))
    return out


# filename -> (ecosystem, parser)
_HANDLERS = {
    "requirements.txt": ("PyPI", _parse_requirements),
    "pipfile.lock": ("PyPI", _parse_pipfile_lock),
    "package-lock.json": ("npm", _parse_package_lock),
    "package.json": ("npm", _parse_package_json),
    "composer.lock": ("Packagist", _parse_composer_lock),
}


def _collect(root: Path) -> list[Dependency]:
    deps: list[Dependency] = []
    if root.is_file():
        candidates = [root]
        base = root.parent
    else:
        candidates = []
        base = root
        import os
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS]
            for fn in filenames:
                if fn.lower() in _HANDLERS or fn.lower().startswith("requirements") and fn.lower().endswith(".txt"):
                    candidates.append(Path(dirpath) / fn)

    for path in candidates:
        key = path.name.lower()
        handler = _HANDLERS.get(key)
        if handler is None and key.startswith("requirements") and key.endswith(".txt"):
            handler = _HANDLERS["requirements.txt"]
        if handler is None:
            continue
        ecosystem, parser = handler
        try:
            text = path.read_text("utf-8", "replace")
        except OSError:
            continue
        rel = str(path.relative_to(base)) if path != base else path.name
        for name, ver in parser(text):
            deps.append(Dependency(ecosystem, name, ver, rel))
            if len(deps) >= _MAX_DEPS:
                return deps
    return deps


def scan_dependencies(root: str | Path) -> list[Finding]:
    """Return findings for known-vulnerable pinned dependencies under `root`."""
    root = Path(root).expanduser()
    if not root.exists():
        return []
    index = _adv_index()
    findings: list[Finding] = []
    seen: set[tuple] = set()

    for dep in _collect(root):
        norm = normalize_name(dep.ecosystem, dep.name)
        for adv in index.get((dep.ecosystem, norm), ()):
            if not is_vulnerable(dep.version, adv):
                continue
            dedupe_key = (dep.source, dep.ecosystem, norm, dep.version, adv.advisory_id)
            if dedupe_key in seen:
                continue
            seen.add(dedupe_key)
            findings.append(make_finding(
                check="code:dependencies",
                title=f"Vulnerable dependency: {dep.name} {dep.version} ({adv.advisory_id})",
                severity=adv.severity,
                category="Vulnerable dependency",
                what_it_means=(
                    f"Your project pins {dep.name} {dep.version}, which has a known "
                    f"security vulnerability ({adv.advisory_id}): {adv.summary} "
                    "Attackers actively scan for outdated packages like this."
                ),
                recommendation=f"Upgrade to {adv.fixed_display} and redeploy.",
                evidence=f"{dep.ecosystem} package {dep.name}=={dep.version} in {dep.source}.",
                location=dep.source,
                references=[f"https://nvd.nist.gov/vuln/detail/{adv.advisory_id}"]
                if adv.advisory_id.startswith("CVE") else list(adv.references),
            ))
    return findings
