"""The CLI's deep scan: coverage, and not crying wolf.

Two things make a scanner useless in practice. One is missing whole classes of
production risk — containers, CI, infrastructure, committed credentials. The
other is flooding the report with matches that are obviously fine, which trains
people to stop reading it. These tests pin down both ends.
"""
import subprocess

import pytest

from sentinel.core.codescan import scan_code
from sentinel.core.codescan.rules import RULES


def _write(tmp_path, rel, content):
    p = tmp_path / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content)
    return p


def _checks(result):
    return {f.check for f in result.findings}


# --------------------------------------------------------------------------- #
# Not crying wolf
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("line", [
    "model.eval()",                                    # PyTorch: set eval mode
    "self.vocoder.eval().to(self.device)",
    "inference_response = inference_request.exec()",   # Triton: run a request
    "llm_responses = llm_request.exec(decoupled=True)",
    "value = ast.literal_eval(raw)",                   # the recommended safe call
])
def test_method_calls_named_eval_or_exec_are_not_code_injection(tmp_path, line):
    """`.eval(`/`.exec(` on an object is not Python's eval()/exec().

    A word boundary alone matches the tail of `model.eval(`, which made every
    ML codebase look like it was riddled with remote code execution.
    """
    _write(tmp_path, "m.py", line + "\n")
    assert "code:py-eval" not in _checks(scan_code(tmp_path, deep=True))


@pytest.mark.parametrize("line", [
    "eval(payload)",
    "exec(user_supplied_code)",
])
def test_real_eval_and_exec_are_still_reported(tmp_path, line):
    _write(tmp_path, "m.py", line + "\n")
    assert "code:py-eval" in _checks(scan_code(tmp_path, deep=True))


def test_a_frontend_calling_its_own_api_is_not_ssrf(tmp_path):
    """Template literals in URLs are how every frontend is written."""
    _write(tmp_path, "src/api.jsx", "\n".join([
        "const r = await axios.post(`${API_BASE}/tts/batch`, formData);",
        "await axios.get(`${API_BASE}/voices`);",
    ]))
    assert "code:js-ssrf" not in _checks(scan_code(tmp_path, deep=True))


def test_a_server_fetching_a_request_supplied_url_is_ssrf(tmp_path):
    _write(tmp_path, "server.js", "const r = await axios.get(req.query.target);\n")
    _write(tmp_path, "api.py", "r = requests.get(request.args['url'])\n")
    checks = _checks(scan_code(tmp_path, deep=True))
    assert "code:js-ssrf" in checks
    assert "code:py-ssrf" in checks


def test_an_example_env_file_is_not_a_leaked_secret(tmp_path):
    """.env.example exists to be committed; flagging it teaches people to ignore us."""
    _write(tmp_path, ".env.example", "DB_PASSWORD=changeme\n")
    assert "code:file-env-committed" not in _checks(scan_code(tmp_path, deep=True))


# --------------------------------------------------------------------------- #
# Coverage: the deployment layer, not just application source
# --------------------------------------------------------------------------- #

def test_finds_container_and_ci_and_infrastructure_risks(tmp_path):
    _write(tmp_path, "Dockerfile", "\n".join([
        "FROM node:latest",
        "ADD https://example.com/setup.sh /setup.sh",
        "ENV DB_PASSWORD=prodpassword123",
        "USER root",
    ]))
    _write(tmp_path, ".github/workflows/ci.yml", "\n".join([
        "on: pull_request_target",
        "jobs:",
        "  b:",
        "    steps:",
        "      - run: echo \"${{ github.event.pull_request.title }}\"",
    ]))
    _write(tmp_path, "infra/main.tf", "\n".join([
        'resource "aws_security_group_rule" "x" { cidr_blocks = ["0.0.0.0/0"] }',
        'resource "aws_s3_bucket" "b" { acl = "public-read" }',
    ]))
    _write(tmp_path, "infra/pod.yaml", "spec:\n  hostNetwork: true\n")

    checks = _checks(scan_code(tmp_path, deep=True))
    for expected in {
        "code:docker-latest-tag", "code:docker-add-remote", "code:docker-secret-env",
        "code:docker-root-user", "code:ci-pull-request-target",
        "code:ci-script-injection", "code:tf-open-ingress", "code:tf-public-storage",
        "code:k8s-host-namespace",
    }:
        assert expected in checks, f"missed {expected}"


def test_finds_authentication_and_crypto_weaknesses(tmp_path):
    _write(tmp_path, "auth.py", "\n".join([
        "claims = jwt.decode(tok, key, algorithms=['none'])",
        "reset_token = str(random.random())",
        "password_hash = hashlib.sha256(pw.encode())",
        "DB = 'postgres://appuser:Hunter2Hunter2@db.internal:5432/prod'",
    ]))
    checks = _checks(scan_code(tmp_path, deep=True))
    for expected in {
        "code:jwt-alg-none", "code:insecure-random-token",
        "code:py-weak-password-hash", "code:db-uri-password",
    }:
        assert expected in checks, f"missed {expected}"


def test_ci_rules_only_apply_inside_workflows(tmp_path):
    """A doc that mentions pull_request_target is not a vulnerable workflow."""
    _write(tmp_path, "docs/notes.yml", "note: pull_request_target is dangerous\n")
    assert "code:ci-pull-request-target" not in _checks(scan_code(tmp_path, deep=True))


# --------------------------------------------------------------------------- #
# Whole-file findings, and reporting honestly
# --------------------------------------------------------------------------- #

def _git_repo(tmp_path, force=True):
    """force=True stages even ignored files, i.e. simulates the mistake."""
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    add = ["git", "-C", str(tmp_path), "add", "-A"] + (["-f"] if force else [])
    subprocess.run(add, check=True)
    subprocess.run(
        ["git", "-C", str(tmp_path), "-c", "user.email=t@t", "-c", "user.name=t",
         "commit", "-qm", "init"], check=True)


def test_finds_committed_credentials_and_databases(tmp_path):
    _write(tmp_path, ".env", "DB_PASSWORD=realvalue\n")
    _write(tmp_path, "app.sqlite", "SQLite format 3 pretend\n")
    _write(tmp_path, "keys/server.pem", "-----BEGIN RSA PRIVATE KEY-----\nMIIabc\n")
    _git_repo(tmp_path)

    checks = _checks(scan_code(tmp_path, deep=True))
    assert {"code:file-env-committed", "code:file-database", "code:file-private-key"} <= checks


def test_an_empty_placeholder_file_is_not_reported_as_a_leak(tmp_path):
    """A 0-byte tracked db file is a habit to fix, not a data breach."""
    (tmp_path / "identifier.sqlite").write_text("")
    _git_repo(tmp_path)
    db = next(f for f in scan_code(tmp_path, deep=True).findings
              if f.check == "code:file-database")
    assert db.severity == "low"
    assert "empty" in db.what_it_means


def test_a_gitignored_env_file_is_not_reported(tmp_path):
    """A .env git never tracked is exactly how it is supposed to work."""
    _write(tmp_path, ".gitignore", ".env\n")
    _write(tmp_path, ".env", "DB_PASSWORD=realvalue\n")
    _git_repo(tmp_path, force=False)
    assert "code:file-env-committed" not in _checks(scan_code(tmp_path, deep=True))


def test_one_bad_file_is_reported_once_not_once_per_rule(tmp_path):
    """The filename check and the line rule must not both bill the same key."""
    _write(tmp_path, "id_rsa", "-----BEGIN RSA PRIVATE KEY-----\nMIIabc\n")
    result = scan_code(tmp_path, deep=True)
    working_tree = [
        f for f in result.findings
        if f.location == "id_rsa" or (f.location or "").startswith("id_rsa:")
    ]
    assert len(working_tree) == 1, [f.check for f in working_tree]


def test_a_noisy_rule_does_not_stop_the_rest_of_the_scan(tmp_path):
    """Hitting a cap must not abandon the walk, or the dependency/history scans.

    This is the failure that matters most: a repeated low-value match early in
    the walk used to silently end the scan, so a critical finding later in the
    project was never looked for at all.
    """
    _write(tmp_path, "aaa_noisy.js", "el.innerHTML = x;\n" * 60)
    _write(tmp_path, "zzz_last.py", "AWS_KEY = 'AKIAIOSFODNN7EXAMPLE'\n")

    from sentinel.core.codescan import scanner

    original = scanner.MAX_PER_RULE
    scanner.MAX_PER_RULE = 5
    try:
        result = scan_code(tmp_path)          # non-deep: the small caps apply
    finally:
        scanner.MAX_PER_RULE = original

    assert "code:aws-access-key" in _checks(result), "scan stopped before the end"
    assert result.suppressed, "over-cap matches must be counted, not dropped silently"
    assert result.truncated


def test_deep_mode_reports_every_occurrence(tmp_path):
    _write(tmp_path, "noisy.js", "el.innerHTML = x;\n" * 150)
    result = scan_code(tmp_path, deep=True)
    assert result.deep and result.rules_run == len(RULES)
    assert not result.suppressed
