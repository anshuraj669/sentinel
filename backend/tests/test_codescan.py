"""Tests for the local codebase (static analysis) scanner."""
from pathlib import Path

from sentinel.core.codescan import scan_code


def _write(tmp_path: Path, rel: str, content: str) -> None:
    p = tmp_path / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content)


def test_detects_planted_vulnerabilities(tmp_path):
    _write(tmp_path, "app.py", "\n".join([
        "import os, hashlib, subprocess",
        "DEBUG = True",
        "AWS_KEY = 'AKIAIOSFODNN7EXAMPLE'",
        "password = 'sup3rSecretValue123'",
        "os.system('ls ' + user_input)",
        "subprocess.run(cmd, shell=True)",
        "cursor.execute(f'SELECT * FROM users WHERE id = {uid}')",
        "h = hashlib.md5(data)",
    ]))
    _write(tmp_path, "front/app.js", "\n".join([
        "el.innerHTML = userData;",
        "eval(payload);",
    ]))
    _write(tmp_path, ".env", "APP_DEBUG=true\nAPP_KEY=base64:abc\n")
    # Should NOT flag: secret read from env, safe yaml.
    _write(tmp_path, "safe.py", "\n".join([
        "import os",
        "password = os.environ['DB_PASSWORD']",
    ]))

    result = scan_code(tmp_path)
    found = {f.check for f in result.findings}

    for expected in {
        "code:aws-access-key", "code:py-debug-true", "code:generic-secret",
        "code:py-os-system", "code:py-shell-true", "code:py-sqli",
        "code:py-weak-hash", "code:js-innerhtml", "code:js-eval",
        "code:env-app-debug",
    }:
        assert expected in found, f"missed {expected}; found={sorted(found)}"

    # The env-sourced password must not be flagged as a hardcoded secret.
    secret_locations = [f.location for f in result.findings if f.check == "code:generic-secret"]
    assert not any("safe.py" in (loc or "") for loc in secret_locations)

    # AWS key evidence must be redacted (not printed in full).
    aws = next(f for f in result.findings if f.check == "code:aws-access-key")
    assert "AKIAIOSFODNN7EXAMPLE" not in (aws.evidence or "")

    assert result.score < 100
    assert result.grade in {"A", "B", "C", "D", "F"}


def test_skips_vendor_and_binaries(tmp_path):
    _write(tmp_path, "node_modules/lib/x.js", "eval(evil)")
    _write(tmp_path, "vendor/y.php", "system($_GET['c'])")
    (tmp_path / "logo.png").write_bytes(b"\x89PNG\x00\x00binary")

    result = scan_code(tmp_path)
    assert result.findings == []
    assert result.score == 100


def test_clean_repo_scores_100(tmp_path):
    _write(tmp_path, "ok.py", "def add(a, b):\n    return a + b\n")
    result = scan_code(tmp_path)
    assert result.findings == []
    assert result.grade == "A"
