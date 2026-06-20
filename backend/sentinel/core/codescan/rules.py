"""Static-analysis rules for the local code scanner.

Each rule is a regex matched line-by-line against source files. Patterns are kept
deliberately specific to limit false positives, and `negative` lets a rule skip
lines that are clearly safe (e.g. a secret read from the environment).
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from ..models import Severity

# Language/file groups
PY = (".py",)
JS = (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue")
PHP = (".php",)
TEMPLATES = (".html", ".htm", ".twig", ".ejs", ".hbs", ".vue", ".jsx", ".tsx", ".php")


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: Severity
    category: str
    pattern: re.Pattern
    what_it_means: str
    recommendation: str
    extensions: tuple[str, ...] = ()       # () = all scanned text files
    filenames: tuple[str, ...] = ()        # basename prefixes, e.g. (".env",)
    references: tuple[str, ...] = ()
    negative: re.Pattern | None = None     # if a line matches this, skip it
    redact: bool = False                   # mask the match in evidence (secrets)


def _mk(
    id, title, severity, category, pattern, what, fix,
    *, ext=(), files=(), refs=(), neg=None, redact=False, flags=re.IGNORECASE,
) -> Rule:
    return Rule(
        id=id, title=title, severity=severity, category=category,
        pattern=re.compile(pattern, flags), what_it_means=what, recommendation=fix,
        extensions=ext, filenames=files, references=refs,
        negative=re.compile(neg, flags) if neg else None, redact=redact,
    )


_OWASP_SECRETS = "https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_password"
_OWASP_SQLI = "https://owasp.org/www-community/attacks/SQL_Injection"
_OWASP_CMDI = "https://owasp.org/www-community/attacks/Command_Injection"
_OWASP_XSS = "https://owasp.org/www-community/attacks/xss/"

RULES: list[Rule] = [
    # ---- Hardcoded secrets ----------------------------------------------------
    _mk(
        "aws-access-key", "Hardcoded AWS access key ID", Severity.CRITICAL, "Secrets",
        r"AKIA[0-9A-Z]{16}",
        "An AWS access key is committed in the code. Anyone who reads the repo can "
        "use it to access your cloud account, run up bills, or steal data.",
        "Remove it, rotate the key in AWS immediately, and load credentials from "
        "environment variables or a secrets manager instead.",
        refs=(_OWASP_SECRETS,), redact=True, flags=0,
    ),
    _mk(
        "private-key", "Private key committed to the repo", Severity.CRITICAL, "Secrets",
        r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----",
        "A cryptographic private key is stored in the code. If leaked, attackers can "
        "impersonate your servers or decrypt traffic.",
        "Remove the key from the repo and its history, and rotate it. Keep private "
        "keys out of source control entirely.",
        redact=True, flags=0,
    ),
    _mk(
        "slack-token", "Hardcoded Slack token", Severity.HIGH, "Secrets",
        r"xox[baprs]-[0-9A-Za-z-]{10,48}",
        "A Slack API token is hardcoded. It can be used to read or post in your "
        "workspace.",
        "Revoke the token in Slack and load it from configuration instead.",
        redact=True, flags=0,
    ),
    _mk(
        "google-api-key", "Hardcoded Google API key", Severity.HIGH, "Secrets",
        r"AIza[0-9A-Za-z_\-]{35}",
        "A Google API key is hardcoded and can be abused against your quota/billing.",
        "Restrict and rotate the key, and load it from the environment.",
        redact=True, flags=0,
    ),
    _mk(
        "generic-secret", "Possible hardcoded secret", Severity.HIGH, "Secrets",
        r"""(?:password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret)\s*[:=]>?\s*["'][^"'\s]{12,}["']""",
        "A password, key or token looks hardcoded in the source. Secrets in code end "
        "up in version history and anyone with repo access can read them.",
        "Move it to an environment variable or secrets manager and rotate the value.",
        refs=(_OWASP_SECRETS,), redact=True,
        neg=r"(?:os\.environ|getenv|process\.env|import\.meta\.env|env\(|<[^>]+>|"
            r"example|changeme|your[_-]|placeholder|xxxx+|dummy|sample|redacted|\$\{|"
            r"\bnull\b|\btrue\b|\bfalse\b)",
    ),
    # ---- SQL injection --------------------------------------------------------
    _mk(
        "py-sqli", "Possible SQL injection (query built from input)", Severity.HIGH, "Injection",
        r"\.execute\(\s*(?:f[\"']|[\"'][^\"']*[\"']\s*[%+]|[^)]*\+\s*\w)",
        "A SQL query is built by string-formatting or concatenation. If user input "
        "reaches it, an attacker can read or modify your whole database.",
        "Use parameterised queries (placeholders + bound values) — never build SQL "
        "by concatenating or formatting strings.",
        ext=PY, refs=(_OWASP_SQLI,),
    ),
    _mk(
        "php-sqli", "Possible SQL injection (request data in query)", Severity.HIGH, "Injection",
        r"(?:query|prepare|mysqli_query|->query)\s*\([^)]*\$_(?:GET|POST|REQUEST|COOKIE)",
        "Request data ($_GET/$_POST/…) is placed directly into a SQL query, allowing "
        "SQL injection.",
        "Use prepared statements with bound parameters (PDO/mysqli) instead of "
        "embedding request data in the query.",
        ext=PHP, refs=(_OWASP_SQLI,),
    ),
    _mk(
        "js-sqli", "Possible SQL injection (template literal in query)", Severity.HIGH, "Injection",
        r"\.(?:query|execute)\(\s*`[^`]*\$\{",
        "A SQL query uses a template literal with interpolated values. Interpolated "
        "user input enables SQL injection.",
        "Use parameterised queries / prepared statements with placeholders.",
        ext=JS, refs=(_OWASP_SQLI,),
    ),
    # ---- Command injection / dangerous exec -----------------------------------
    _mk(
        "py-os-system", "Shell command execution (os.system)", Severity.HIGH, "Injection",
        r"\bos\.system\s*\(",
        "os.system runs a string through the shell. If any user input is included, "
        "an attacker can run arbitrary commands on your server.",
        "Use subprocess with an argument list and shell=False, and validate input.",
        ext=PY, refs=(_OWASP_CMDI,),
    ),
    _mk(
        "py-shell-true", "Subprocess with shell=True", Severity.HIGH, "Injection",
        r"subprocess\.\w+\([^)]*shell\s*=\s*True",
        "Running a subprocess with shell=True passes the command through the shell, "
        "which enables command injection if input is interpolated.",
        "Pass the command as a list of arguments and keep shell=False (the default).",
        ext=PY, refs=(_OWASP_CMDI,),
    ),
    _mk(
        "py-eval", "Use of eval()/exec()", Severity.HIGH, "Injection",
        r"\b(?:eval|exec)\s*\(",
        "eval/exec run arbitrary code. If attacker-influenced data reaches them, it "
        "becomes remote code execution.",
        "Avoid eval/exec. Parse data explicitly (e.g. ast.literal_eval, json.loads).",
        ext=PY,
    ),
    _mk(
        "js-eval", "Use of eval()", Severity.HIGH, "Injection",
        r"\beval\s*\(",
        "eval() executes arbitrary JavaScript. With any untrusted input this is "
        "remote/script code execution.",
        "Remove eval(). Use JSON.parse for data, or a safe expression approach.",
        ext=JS,
    ),
    _mk(
        "js-child-exec", "Shell exec from user input (child_process)", Severity.HIGH, "Injection",
        r"\bexec(?:Sync)?\s*\(\s*(?:`[^`]*\$\{|['\"][^'\"]*['\"]\s*\+|\w+\s*\+)",
        "A shell command is built by concatenation/interpolation. If input is "
        "included, attackers can run commands on the host.",
        "Use execFile/spawn with an argument array, or strictly validate input.",
        ext=JS, refs=(_OWASP_CMDI,),
    ),
    _mk(
        "php-cmd", "Dangerous command execution function", Severity.HIGH, "Injection",
        r"\b(?:system|exec|shell_exec|passthru|popen|proc_open|eval)\s*\(",
        "PHP shell/eval functions run commands or code; with user input this is "
        "command/code injection.",
        "Avoid these functions. If unavoidable, use escapeshellarg and allow-lists.",
        ext=PHP, refs=(_OWASP_CMDI,),
    ),
    # ---- Insecure deserialization ---------------------------------------------
    _mk(
        "py-pickle", "Insecure deserialization (pickle)", Severity.HIGH, "Deserialization",
        r"\bpickle\.loads?\s*\(",
        "Unpickling untrusted data can execute arbitrary code.",
        "Don't unpickle untrusted input. Use JSON or a safe serialization format.",
        ext=PY,
    ),
    _mk(
        "py-yaml-load", "Unsafe yaml.load()", Severity.MEDIUM, "Deserialization",
        r"\byaml\.load\s*\(",
        "yaml.load without SafeLoader can construct arbitrary Python objects from "
        "untrusted YAML, leading to code execution.",
        "Use yaml.safe_load() (or Loader=yaml.SafeLoader).",
        ext=PY, neg=r"SafeLoader|safe_load",
    ),
    _mk(
        "php-unserialize", "Use of unserialize()", Severity.MEDIUM, "Deserialization",
        r"\bunserialize\s*\(",
        "unserialize on untrusted input can trigger object-injection attacks.",
        "Use json_decode for untrusted data, or allowed_classes => false.",
        ext=PHP,
    ),
    # ---- Cross-site scripting --------------------------------------------------
    _mk(
        "react-dangerous-html", "React dangerouslySetInnerHTML", Severity.MEDIUM, "Cross-site scripting",
        r"dangerouslySetInnerHTML",
        "Rendering raw HTML can inject scripts (XSS) if the content isn't sanitised.",
        "Avoid it, or sanitise the HTML (e.g. DOMPurify) before rendering.",
        ext=JS, refs=(_OWASP_XSS,),
    ),
    _mk(
        "vue-v-html", "Vue v-html (raw HTML output)", Severity.MEDIUM, "Cross-site scripting",
        r"v-html\s*=",
        "v-html renders unescaped HTML, which is an XSS risk for untrusted content.",
        "Render text with interpolation, or sanitise the HTML first.",
        ext=JS, refs=(_OWASP_XSS,),
    ),
    _mk(
        "js-innerhtml", "Assignment to innerHTML", Severity.MEDIUM, "Cross-site scripting",
        r"\.innerHTML\s*=",
        "Writing to innerHTML with untrusted data injects scripts (DOM XSS).",
        "Use textContent, or sanitise before assigning.",
        ext=JS, refs=(_OWASP_XSS,),
    ),
    _mk(
        "blade-unescaped", "Unescaped Blade output {!! !!}", Severity.MEDIUM, "Cross-site scripting",
        r"\{!!",
        "Blade's {!! !!} prints unescaped HTML, an XSS risk for user data.",
        "Use {{ }} which escapes output, unless the content is trusted/sanitised.",
        ext=PHP, refs=(_OWASP_XSS,),
    ),
    # ---- Insecure configuration ------------------------------------------------
    _mk(
        "py-debug-true", "Debug mode enabled", Severity.MEDIUM, "Insecure configuration",
        r"\bDEBUG\s*=\s*True",
        "Debug mode exposes stack traces, settings and sometimes secrets to visitors.",
        "Set DEBUG=False in production and drive it from the environment.",
        ext=PY, flags=0,
    ),
    _mk(
        "env-app-debug", "APP_DEBUG enabled", Severity.MEDIUM, "Insecure configuration",
        r"APP_DEBUG\s*=\s*true",
        "APP_DEBUG=true reveals detailed error pages (and often config) in production.",
        "Set APP_DEBUG=false outside local development.",
        files=(".env",),
    ),
    _mk(
        "py-tls-verify-off", "TLS verification disabled (verify=False)", Severity.MEDIUM, "Insecure configuration",
        r"verify\s*=\s*False",
        "Disabling certificate verification allows man-in-the-middle attacks on "
        "outbound HTTPS calls.",
        "Remove verify=False; trust the system CA store (or pin a known CA).",
        ext=PY,
    ),
    _mk(
        "node-tls-off", "TLS verification disabled (rejectUnauthorized:false)", Severity.HIGH, "Insecure configuration",
        r"rejectUnauthorized\s*:\s*false",
        "Disabling TLS verification in Node allows man-in-the-middle attacks.",
        "Remove rejectUnauthorized:false and use valid certificates.",
        ext=JS,
    ),
    _mk(
        "cors-wildcard", "Wildcard CORS origin", Severity.MEDIUM, "Insecure configuration",
        r"""(?:Access-Control-Allow-Origin["']?\s*[:,]\s*["']\*|allow_origins\s*=\s*\[\s*["']\*["'])""",
        "Allowing any origin (*) lets other websites call your API from users' "
        "browsers, which can leak data if combined with credentials.",
        "List specific trusted origins instead of using *.",
    ),
    # ---- Weak cryptography -----------------------------------------------------
    _mk(
        "py-weak-hash", "Weak hash function (MD5/SHA1)", Severity.MEDIUM, "Weak cryptography",
        r"hashlib\.(?:md5|sha1)\s*\(",
        "MD5/SHA1 are broken for security use (e.g. hashing passwords or signatures).",
        "Use SHA-256+ for integrity, and bcrypt/argon2 for passwords.",
        ext=PY,
    ),
    _mk(
        "weak-hash-call", "Weak hash function (md5/sha1)", Severity.MEDIUM, "Weak cryptography",
        r"\b(?:md5|sha1)\s*\(",
        "MD5/SHA1 are insecure for passwords, tokens or signatures.",
        "Use SHA-256+ for integrity and bcrypt/argon2 for passwords.",
        ext=PHP + JS,
    ),
]
