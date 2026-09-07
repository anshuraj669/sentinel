"""Static-analysis rules for the local code scanner.

Each rule is a regex matched line-by-line against source files. Patterns are kept
deliberately specific to limit false positives, and `negative` lets a rule skip
lines that are clearly safe (e.g. a secret read from the environment).
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from ..models import Severity

# A *bare* function call, not a method on an object. `\b` is not enough on its
# own: it happily matches the tail of `model.eval(`, `request.exec(` or
# `$db->query(`, which is how a PyTorch/Triton codebase ends up looking like it
# is "full of eval() injection".
BARE = r"(?<![\w.$>:])"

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
    path_re: object = None                 # matched against the relative path
    references: tuple[str, ...] = ()
    negative: re.Pattern | None = None     # if a line matches this, skip it
    redact: bool = False                   # mask the match in evidence (secrets)


def _mk(
    id, title, severity, category, pattern, what, fix,
    *, ext=(), files=(), paths=None, refs=(), neg=None, redact=False,
    flags=re.IGNORECASE,
) -> Rule:
    return Rule(
        id=id, title=title, severity=severity, category=category,
        pattern=re.compile(pattern, flags), what_it_means=what, recommendation=fix,
        extensions=ext, filenames=files,
        path_re=re.compile(paths, re.IGNORECASE) if paths else None, references=refs,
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
        BARE + r"os\.system\s*\(",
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
        BARE + r"(?:eval|exec)\s*\(",
        "eval/exec run arbitrary code. If attacker-influenced data reaches them, it "
        "becomes remote code execution.",
        "Avoid eval/exec. Parse data explicitly (e.g. ast.literal_eval, json.loads).",
        ext=PY,
    ),
    _mk(
        "js-eval", "Use of eval()", Severity.HIGH, "Injection",
        BARE + r"eval\s*\(",
        "eval() executes arbitrary JavaScript. With any untrusted input this is "
        "remote/script code execution.",
        "Remove eval(). Use JSON.parse for data, or a safe expression approach.",
        ext=JS,
    ),
    _mk(
        "js-child-exec", "Shell exec from user input (child_process)", Severity.HIGH, "Injection",
        BARE + r"exec(?:Sync)?\s*\(\s*(?:`[^`]*\$\{|['\"][^'\"]*['\"]\s*\+|\w+\s*\+)",
        "A shell command is built by concatenation/interpolation. If input is "
        "included, attackers can run commands on the host.",
        "Use execFile/spawn with an argument array, or strictly validate input.",
        ext=JS, refs=(_OWASP_CMDI,),
    ),
    _mk(
        "php-cmd", "Dangerous command execution function", Severity.HIGH, "Injection",
        BARE + r"(?:system|exec|shell_exec|passthru|popen|proc_open|eval)\s*\(",
        "PHP shell/eval functions run commands or code; with user input this is "
        "command/code injection.",
        "Avoid these functions. If unavoidable, use escapeshellarg and allow-lists.",
        ext=PHP, refs=(_OWASP_CMDI,),
    ),
    # ---- Insecure deserialization ---------------------------------------------
    _mk(
        "py-pickle", "Insecure deserialization (pickle)", Severity.HIGH, "Deserialization",
        BARE + r"pickle\.loads?\s*\(",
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
        BARE + r"(?:md5|sha1)\s*\(",
        "MD5/SHA1 are insecure for passwords, tokens or signatures.",
        "Use SHA-256+ for integrity and bcrypt/argon2 for passwords.",
        ext=PHP + JS,
    ),
]


# =============================================================================
# Deep rule pack
# =============================================================================
# The rules above cover the classic "is this obviously broken" cases. These go
# after the things that actually get production systems taken over: credentials
# for specific providers, the injection sinks that are reachable from a request,
# session and crypto mistakes, and the deployment/CI layer — where a container
# running as root or a workflow that checks out an attacker's branch is worth
# more to an attacker than any single line of application code.

YAML = (".yml", ".yaml")
TF = (".tf", ".tfvars")
SHELL = (".sh", ".bash", ".zsh", ".ksh")
CONF = (".conf", ".cfg", ".ini", ".toml", ".properties")
GO = (".go",)
RUBY = (".rb", ".erb")
JAVA = (".java", ".kt")
CS = (".cs",)
ANY_CODE = PY + JS + PHP + GO + RUBY + JAVA + CS

_OWASP_SSRF = "https://owasp.org/www-community/attacks/Server_Side_Request_Forgery"
_OWASP_PATH = "https://owasp.org/www-community/attacks/Path_Traversal"
_OWASP_XXE = "https://owasp.org/www-community/vulnerabilities/XML_External_Entity_(XXE)_Processing"
_CWE_RANDOM = "https://cwe.mitre.org/data/definitions/338.html"

RULES += [
    # ---- Provider credentials -------------------------------------------------
    _mk(
        "github-token", "Hardcoded GitHub token", Severity.CRITICAL, "Secrets",
        r"gh[pousr]_[0-9A-Za-z]{36,}",
        "A GitHub token is committed. It can be used to read private repositories, "
        "push code, or trigger workflows as you.",
        "Revoke the token on GitHub now and load it from the environment or a secrets manager.",
        refs=(_OWASP_SECRETS,), redact=True, flags=0,
    ),
    _mk(
        "stripe-key", "Hardcoded Stripe secret key", Severity.CRITICAL, "Secrets",
        r"[sr]k_(?:live|test)_[0-9A-Za-z]{20,}",
        "A Stripe secret key is in the source. A live key lets anyone move money and "
        "read customer payment data.",
        "Roll the key in the Stripe dashboard immediately and load it from configuration.",
        refs=(_OWASP_SECRETS,), redact=True, flags=0,
    ),
    _mk(
        "openai-key", "Hardcoded AI provider API key", Severity.CRITICAL, "Secrets",
        r"(?:sk-ant-[0-9A-Za-z_\-]{20,}|sk-(?:proj-)?[0-9A-Za-z_\-]{32,})",
        "An AI provider API key is committed. Anyone with the repo can spend against "
        "your account and read anything the key is scoped to.",
        "Revoke and reissue the key with the provider, then load it from the environment.",
        refs=(_OWASP_SECRETS,), redact=True, flags=0,
    ),
    _mk(
        "npm-token", "Hardcoded npm token", Severity.HIGH, "Secrets",
        r"npm_[0-9A-Za-z]{36}",
        "An npm access token is committed. It can publish packages under your account "
        "— a direct supply-chain risk for anyone installing them.",
        "Revoke the token on npmjs.com and use a CI secret instead.",
        redact=True, flags=0,
    ),
    _mk(
        "twilio-sendgrid", "Hardcoded Twilio/SendGrid credential", Severity.HIGH, "Secrets",
        r"(?:SK[0-9a-fA-F]{32}|SG\.[0-9A-Za-z_\-]{20,}\.[0-9A-Za-z_\-]{20,})",
        "A messaging provider credential is committed; it can be used to send mail or "
        "SMS as you, which is commonly abused for phishing.",
        "Revoke the credential with the provider and move it into configuration.",
        redact=True, flags=0,
    ),
    _mk(
        "jwt-literal", "Hardcoded JSON Web Token", Severity.HIGH, "Secrets",
        r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}",
        "A signed JWT is embedded in the source. If it is a real session or service "
        "token, anyone with the repo can replay it and act as that identity.",
        "Remove the token, rotate the signing key, and obtain tokens at runtime.",
        redact=True, flags=0,
    ),
    _mk(
        "db-uri-password", "Database URL with an embedded password", Severity.CRITICAL, "Secrets",
        r"(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp|mssql)://[^:/@\s\"']+:[^@\s\"']{3,}@",
        "A database connection string contains a live username and password. It is "
        "everything an attacker needs to read or destroy your data directly.",
        "Rotate the database credentials and build the URL from environment variables.",
        refs=(_OWASP_SECRETS,), redact=True,
        neg=r"(?:example|localhost:.*(?:password|pass|changeme)@|your[_-]|placeholder|\$\{|<[^>]+>|:password@|:pass@)",
    ),
    _mk(
        "basic-auth-url", "Credentials embedded in a URL", Severity.HIGH, "Secrets",
        r"https?://[^:/@\s\"']+:[^@\s\"']{3,}@[^\s\"'/]+",
        "A URL carries a username and password inline. These leak through logs, "
        "proxies, browser history and error reports.",
        "Send credentials in an Authorization header instead, and rotate the exposed value.",
        redact=True,
        neg=r"(?:example|your[_-]|placeholder|\$\{|<[^>]+>|user:pass|username:password)",
    ),

    # ---- Injection sinks reachable from a request -----------------------------
    _mk(
        "py-ssrf", "Outbound request to a user-supplied URL (SSRF)", Severity.HIGH, "Injection",
        r"(?:requests|httpx|urllib\.request|aiohttp)\.?\w*\.(?:get|post|put|delete|request|urlopen|head)\s*\("
        r"[^\n]*(?:request\.(?:args|form|json|GET|POST|data|query_params)|flask\.request|"
        r"self\.request\.|\bparams\[[\"']|input\s*\()",
        "Your server fetches a URL that a user can influence. Attackers point this at "
        "internal services (cloud metadata, admin panels, databases) that are not "
        "reachable from the internet — a common route to full cloud account takeover.",
        "Validate the URL against an allow-list of hosts, reject private/loopback and "
        "link-local addresses, and disable redirects on the request.",
        ext=PY, refs=(_OWASP_SSRF,),
    ),
    _mk(
        "js-ssrf", "Outbound request to a user-supplied URL (SSRF)", Severity.HIGH, "Injection",
        r"(?:axios|fetch|got|superagent|request)\s*[.(][^\n]*"
        r"(?:req\.(?:query|body|params|headers)|ctx\.request\.|event\.queryStringParameters)",
        "The server fetches a URL built from request data. Attackers use this to reach "
        "internal-only services such as cloud metadata endpoints.",
        "Allow-list the destination host and block private/loopback addresses before fetching.",
        ext=JS, refs=(_OWASP_SSRF,),
    ),
    _mk(
        "py-path-traversal", "File path built from request data", Severity.HIGH, "Injection",
        r"(?:open|send_file|send_from_directory|FileResponse|os\.remove|shutil\.(?:copy|move))\s*\("
        r"[^)]*(?:request\.(?:args|form|json|GET|POST|data)|params\[|\+\s*(?:filename|path|name)\b)",
        "A filesystem path is assembled from user input. With `../` an attacker can "
        "read or overwrite files outside the intended folder — config, keys, source.",
        "Resolve the final path and confirm it stays inside the intended directory "
        "(os.path.realpath + prefix check), or index files by an opaque ID.",
        ext=PY, refs=(_OWASP_PATH,),
    ),
    _mk(
        "js-path-traversal", "File path built from request data", Severity.HIGH, "Injection",
        r"(?:readFile|readFileSync|createReadStream|sendFile|unlink|writeFile)\s*\("
        r"[^)]*(?:req\.(?:query|body|params)|`[^`]*\$\{)",
        "A file path is built from request data, so `../` lets an attacker escape the "
        "intended directory and read arbitrary files.",
        "Normalise the resolved path and verify it is still under the base directory.",
        ext=JS, refs=(_OWASP_PATH,),
    ),
    _mk(
        "py-xxe", "XML parsed without disabling external entities", Severity.HIGH, "Injection",
        r"(?:xml\.etree|minidom|xml\.sax|lxml\.etree)\.?\w*\.(?:parse|fromstring|parseString)\s*\(",
        "Standard XML parsers resolve external entities, letting an attacker read local "
        "files or make your server issue requests just by uploading XML.",
        "Parse untrusted XML with defusedxml, or explicitly disable DTD and entity resolution.",
        ext=PY, refs=(_OWASP_XXE,),
    ),
    _mk(
        "nosql-injection", "Query object built from request data (NoSQL injection)", Severity.HIGH, "Injection",
        r"(?:find|findOne|deleteOne|updateOne|find_one|delete_one)\s*\(\s*\{[^}]*(?:req\.(?:query|body|params)|request\.(?:args|json|form))",
        "A database query object is built straight from request data. Operators like "
        "$ne or $gt smuggled in that data turn a login check into an auth bypass.",
        "Cast values to the expected type (string/number) before querying, and reject "
        "keys beginning with $.",
        ext=JS + PY,
    ),
    _mk(
        "py-template-injection", "Template rendered from a string (SSTI)", Severity.HIGH, "Injection",
        r"(?:Template|from_string|render_template_string)\s*\(\s*(?:f[\"']|[^)]*(?:\+|%|\.format\(|request\.))",
        "A template is built from a runtime string. If user input reaches the template "
        "source, Jinja/Mako expressions execute — which is remote code execution.",
        "Render a fixed template file and pass user data in as variables, never as template text.",
        ext=PY,
    ),
    _mk(
        "js-new-function", "Dynamic code via new Function()/setTimeout(string)", Severity.HIGH, "Injection",
        r"(?:new\s+Function\s*\(|(?:setTimeout|setInterval)\s*\(\s*[\"'`])",
        "Building a function from a string executes whatever ends up in it — the same "
        "risk as eval().",
        "Pass a real function reference instead of a code string.",
        ext=JS,
    ),
    _mk(
        "js-open-redirect", "Redirect target taken from request data", Severity.MEDIUM, "Injection",
        r"(?:res\.redirect|location\.(?:href|replace)\s*=|window\.location\s*=)\s*[^;]*(?:req\.(?:query|body|params)|location\.search|searchParams\.get)",
        "The redirect destination comes from the request, so a link on your domain can "
        "silently bounce victims to an attacker's site — the classic phishing lever.",
        "Allow-list permitted destinations, or only accept relative paths.",
        ext=JS,
    ),
    _mk(
        "py-mass-assignment", "Model populated directly from request data", Severity.MEDIUM, "Broken access control",
        r"(?:\*\*request\.(?:json|form|data|POST)|objects\.create\s*\(\s*\*\*)",
        "Every field a user sends is written to the model, including ones they should "
        "not control — is_admin, role, balance. This is a common privilege-escalation route.",
        "Copy an explicit list of permitted fields instead of splatting the whole payload.",
        ext=PY,
    ),

    # ---- Authentication, sessions and access control --------------------------
    _mk(
        "jwt-alg-none", "JWT signature verification effectively disabled", Severity.CRITICAL, "Broken authentication",
        r"(?:algorithms\s*=\s*\[\s*[\"']none[\"']|[\"']alg[\"']\s*:\s*[\"']none[\"']|verify_signature[\"']?\s*:\s*False|verify\s*=\s*False[^)]*jwt|jwt\.decode\s*\([^)]*verify\s*=\s*False)",
        "Tokens are accepted without a valid signature. Anyone can forge a token for "
        "any user, including an administrator — a complete authentication bypass.",
        "Always verify with an explicit algorithm allow-list (e.g. algorithms=['RS256']) "
        "and never disable signature verification.",
    ),
    _mk(
        "jwt-decode-unverified", "JWT decoded without verification", Severity.HIGH, "Broken authentication",
        r"(?:jwt\.decode\s*\([^)]*options\s*=\s*\{[^}]*verify|jwt\.get_unverified|jwtDecode\s*\(|decode\s*\([^)]*complete\s*:\s*true)",
        "The token's contents are read without checking who signed it, so its claims "
        "cannot be trusted for any authorisation decision.",
        "Use jwt.verify with the signing key before reading any claim.",
    ),
    _mk(
        "insecure-random-token", "Security value from a non-cryptographic random", Severity.HIGH, "Weak cryptography",
        r"(?:token|secret|password|salt|nonce|otp|session|reset|api[_-]?key)\w*\s*(?:=|:|\breturn\b)[^;\n]*"
        r"(?:Math\.random|random\.(?:random|randint|choice|randrange|sample|shuffle)|mt_rand|\brand\s*\()"
        r"|(?:def|function|func)\s+\w*(?:token|secret|password|salt|nonce|otp|session|reset)\w*\s*\([^\n]*"
        r"(?:Math\.random|random\.(?:random|randint|choice|randrange)|mt_rand)",
        "A token, password or session value is generated with a predictable random "
        "number generator. Attackers can reproduce the sequence and guess valid values.",
        "Use a cryptographic source: secrets (Python), crypto.randomBytes (Node), "
        "random_bytes (PHP).",
        refs=(_CWE_RANDOM,),
    ),
    _mk(
        "cookie-insecure", "Session cookie without Secure/HttpOnly", Severity.MEDIUM, "Broken authentication",
        r"(?:httponly\s*[:=]\s*(?:false|0)|secure\s*[:=]\s*false|SESSION_COOKIE_(?:HTTPONLY|SECURE)\s*=\s*False)",
        "A cookie without HttpOnly can be stolen by injected JavaScript; without Secure "
        "it is sent over plain HTTP where it can be intercepted.",
        "Set HttpOnly and Secure on session cookies, plus SameSite=Lax or Strict.",
    ),
    _mk(
        "cookie-samesite-none", "Cookie with SameSite=None", Severity.MEDIUM, "Broken authentication",
        r"samesite\s*[:=]\s*[\"']?none",
        "SameSite=None means the cookie is attached to cross-site requests, which "
        "re-opens cross-site request forgery unless CSRF tokens are enforced.",
        "Use SameSite=Lax (or Strict) unless a third-party context genuinely requires None.",
    ),
    _mk(
        "csrf-disabled", "CSRF protection disabled", Severity.HIGH, "Broken access control",
        r"(?:csrf_exempt|CSRF_ENABLED\s*=\s*False|WTF_CSRF_ENABLED\s*=\s*False|csrf\s*:\s*false|"
        r"csrfProtection\s*:\s*false|VerifyCsrfToken|\$except\s*=\s*\[)",
        "Without CSRF protection, another website can make a logged-in user's browser "
        "perform actions on your site — change email, transfer funds, delete data.",
        "Keep CSRF middleware enabled and submit a token with every state-changing request.",
    ),
    _mk(
        "auth-comparison", "Secret compared with ==", Severity.MEDIUM, "Weak cryptography",
        r"(?:token|secret|signature|hmac|api[_-]?key|password)\w*\s*(?:==|!=|===|!==)\s*(?:[\"'][^\"']{8,}[\"']|\w+)",
        "Comparing secrets with a normal equality check leaks how much of the value was "
        "correct through timing, which lets an attacker recover it byte by byte.",
        "Use a constant-time comparison: hmac.compare_digest, crypto.timingSafeEqual, hash_equals.",
        neg=r"(?:compare_digest|timingSafeEqual|hash_equals|is None|is not None|== None|!= None|=== null|!== null|\.length|len\()",
    ),
    _mk(
        "py-weak-password-hash", "Password stored with a fast hash", Severity.HIGH, "Weak cryptography",
        r"(?:password|passwd|pwd)\w*\s*=\s*[^;\n]*hashlib\.(?:md5|sha1|sha256|sha512)\s*\(",
        "General-purpose hashes are far too fast for passwords — a leaked database can "
        "be cracked at billions of guesses per second.",
        "Use bcrypt, scrypt or argon2 (e.g. passlib, werkzeug.security).",
        ext=PY,
    ),
    _mk(
        "crypto-ecb", "Encryption in ECB mode", Severity.HIGH, "Weak cryptography",
        r"(?:MODE_ECB|[\"']aes-\d+-ecb[\"']|/ECB/)",
        "ECB encrypts identical blocks identically, so the ciphertext leaks the shape of "
        "your data and blocks can be reordered or replayed.",
        "Use an authenticated mode such as AES-GCM with a unique nonce per message.",
    ),
    _mk(
        "crypto-static-iv", "Hardcoded encryption IV/nonce", Severity.HIGH, "Weak cryptography",
        r"(?:iv|nonce)\s*[:=]\s*(?:[\"'][^\"']{8,}[\"']|b[\"'][^\"']{8,}[\"']|Buffer\.from\s*\(\s*[\"'])",
        "Reusing a fixed IV/nonce destroys the security of the cipher — with stream and "
        "GCM modes it can reveal the plaintext and even the key.",
        "Generate a fresh random IV for every encryption and store it alongside the ciphertext.",
    ),

    # ---- Framework and server configuration -----------------------------------
    _mk(
        "django-allowed-hosts", "ALLOWED_HOSTS accepts any host", Severity.MEDIUM, "Insecure configuration",
        r"ALLOWED_HOSTS\s*=\s*\[\s*[\"']\*[\"']",
        "Accepting any Host header enables cache poisoning and password-reset links "
        "that point at an attacker's domain.",
        "List your real hostnames in ALLOWED_HOSTS.",
        ext=PY,
    ),
    _mk(
        "django-secret-key", "Django SECRET_KEY hardcoded", Severity.CRITICAL, "Secrets",
        r"SECRET_KEY\s*=\s*[\"'][^\"']{16,}[\"']",
        "The SECRET_KEY signs sessions and password-reset tokens. Anyone who knows it "
        "can forge a session for any user, including staff.",
        "Load it from the environment and rotate the exposed value.",
        ext=PY, redact=True,
        neg=r"(?:os\.environ|getenv|config\(|env\(|placeholder|your[_-]|change|example)",
    ),
    _mk(
        "flask-debug-run", "Flask/FastAPI started in debug mode", Severity.HIGH, "Insecure configuration",
        r"(?:app\.run\s*\([^)]*debug\s*=\s*True|debug\s*=\s*True[^)]*\)\s*$)",
        "Flask's debug mode exposes an interactive console on error pages. Reaching it "
        "on a production host is direct remote code execution.",
        "Never run with debug=True outside your own machine; drive it from an env var.",
        ext=PY, flags=0,
    ),
    _mk(
        "bind-all-interfaces", "Service bound to all network interfaces", Severity.MEDIUM, "Insecure configuration",
        r"(?:host\s*=\s*[\"']0\.0\.0\.0[\"']|--host[= ]0\.0\.0\.0|[\"']0\.0\.0\.0:\d+[\"'])",
        "Binding to 0.0.0.0 exposes the service on every interface. On a cloud host "
        "that often means the public internet, including admin and database ports.",
        "Bind to 127.0.0.1 and put a reviewed reverse proxy or firewall in front.",
    ),
    _mk(
        "cors-credentials-wildcard", "CORS allows any origin with credentials", Severity.HIGH, "Insecure configuration",
        r"(?:allow_credentials\s*=\s*True|credentials\s*:\s*true)",
        "Allowing credentials together with a wildcard or reflected origin lets any "
        "website make authenticated requests as your logged-in users and read the replies.",
        "Send credentials only to an explicit list of trusted origins, never with '*' "
        "or a reflected Origin header.",
    ),
    _mk(
        "graphql-introspection", "GraphQL introspection/playground enabled", Severity.LOW, "Insecure configuration",
        r"(?:introspection\s*:\s*true|playground\s*:\s*true|graphiql\s*=\s*True)",
        "Introspection publishes your entire API schema, which is the first thing an "
        "attacker enumerates when looking for unprotected mutations.",
        "Disable introspection and the playground in production builds.",
    ),
    _mk(
        "disable-cert-check-cli", "Certificate check disabled in a command", Severity.MEDIUM, "Insecure configuration",
        r"(?:curl[^\n]*\s(?:-k|--insecure)\b|wget[^\n]*--no-check-certificate|"
        r"NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*[\"']?0|PYTHONHTTPSVERIFY\s*=\s*[\"']?0)",
        "TLS certificate checking is switched off, so anyone on the network path can "
        "impersonate the server and read or alter the traffic.",
        "Remove the flag and install the correct CA certificates instead.",
    ),
    _mk(
        "sudo-nopasswd", "Passwordless sudo granted", Severity.MEDIUM, "Insecure configuration",
        r"NOPASSWD\s*:\s*ALL",
        "Any process that reaches this account can become root with no further check, "
        "so a small foothold becomes a full host compromise.",
        "Grant sudo only for the specific commands required, and require a password where possible.",
    ),
    _mk(
        "curl-pipe-shell", "Remote script piped straight into a shell", Severity.MEDIUM, "Supply chain",
        r"(?:curl|wget)\s[^\n|]*\|\s*(?:sudo\s+)?(?:ba|z|k)?sh\b",
        "Whatever that URL returns at the moment of the build runs with full privileges. "
        "If the host is ever compromised, so is every machine that ran this.",
        "Download to a file, pin and verify a checksum, then execute it.",
        ext=SHELL + YAML + CONF, files=("dockerfile", "makefile"),
    ),

    # ---- Containers, orchestration and infrastructure -------------------------
    _mk(
        "docker-root-user", "Container runs as root", Severity.MEDIUM, "Insecure configuration",
        r"^\s*USER\s+(?:root|0)\s*$",
        "A process that escapes the application still holds root inside the container, "
        "which makes escaping to the host far easier.",
        "Create an unprivileged user and end the Dockerfile with `USER app`.",
        files=("dockerfile",),
    ),
    _mk(
        "docker-latest-tag", "Base image pinned to :latest", Severity.LOW, "Supply chain",
        r"^\s*FROM\s+\S+:latest\b",
        "`latest` means every build can pull a different image, so you cannot tell what "
        "is actually running or reproduce a build to investigate an incident.",
        "Pin a specific version, ideally by digest (image@sha256:…).",
        files=("dockerfile",),
    ),
    _mk(
        "docker-add-remote", "ADD used to fetch a remote URL", Severity.MEDIUM, "Supply chain",
        r"^\s*ADD\s+https?://",
        "ADD downloads and unpacks remote content at build time with no integrity check, "
        "so a compromised host silently gets code into your image.",
        "Use COPY for local files; fetch remote artefacts explicitly and verify a checksum.",
        files=("dockerfile",),
    ),
    _mk(
        "docker-secret-env", "Secret baked into an image layer", Severity.HIGH, "Secrets",
        r"^\s*(?:ENV|ARG)\s+\w*(?:PASSWORD|SECRET|TOKEN|API_?KEY|PRIVATE_KEY)\w*\s*[= ]\s*\S{6,}",
        "Values set with ENV/ARG are stored in the image and readable by anyone who can "
        "pull it — deleting the file in a later layer does not remove it.",
        "Inject secrets at runtime, or use BuildKit secret mounts that leave no layer behind.",
        files=("dockerfile",), redact=True,
        neg=r"(?:\$\{|placeholder|example|changeme|your[_-]|dummy)",
    ),
    _mk(
        "compose-privileged", "Privileged container", Severity.HIGH, "Insecure configuration",
        r"(?:privileged\s*:\s*true|allowPrivilegeEscalation\s*:\s*true|--privileged\b)",
        "A privileged container has essentially the host's own capabilities, so "
        "compromising it is equivalent to compromising the host.",
        "Drop privileged mode and grant only the specific capabilities the workload needs.",
        ext=YAML, files=("dockerfile", "makefile"),
    ),
    _mk(
        "k8s-host-namespace", "Pod shares the host network or PID namespace", Severity.HIGH, "Insecure configuration",
        r"(?:hostNetwork\s*:\s*true|hostPID\s*:\s*true|hostIPC\s*:\s*true)",
        "The pod can see the host's network or processes, bypassing the isolation that "
        "makes a container boundary worth anything.",
        "Remove hostNetwork/hostPID/hostIPC unless a specific system component requires them.",
        ext=YAML,
    ),
    _mk(
        "k8s-run-as-root", "Workload explicitly allowed to run as root", Severity.MEDIUM, "Insecure configuration",
        r"runAsNonRoot\s*:\s*false",
        "Turning off the non-root guarantee lets the workload run as UID 0, widening the "
        "blast radius of any application-level compromise.",
        "Set runAsNonRoot: true and give the container a dedicated UID.",
        ext=YAML,
    ),
    _mk(
        "k8s-secret-literal", "Secret value written into a manifest", Severity.HIGH, "Secrets",
        r"(?:^\s*(?:password|token|secret|apiKey|api_key)\s*:\s*[\"']?[^\s\"'{$][^\s\"']{7,})",
        "Manifests live in git, so a value here is a credential published to everyone "
        "with repository access.",
        "Reference a Secret object or an external secrets manager instead of an inline value.",
        ext=YAML, redact=True,
        neg=r"(?:\$\{|\{\{|valueFrom|secretKeyRef|configMapKeyRef|example|changeme|your[_-]|placeholder|<)",
    ),
    _mk(
        "tf-open-ingress", "Security group open to the whole internet", Severity.HIGH, "Insecure configuration",
        r"(?:cidr_blocks\s*=\s*\[\s*[\"']0\.0\.0\.0/0|source_ranges\s*=\s*\[\s*[\"']0\.0\.0\.0/0)",
        "This opens the port to every address on the internet. On a database or admin "
        "port it is scanned and attacked within minutes of going live.",
        "Restrict the CIDR to your own networks, or front the service with a load balancer/VPN.",
        ext=TF,
    ),
    _mk(
        "tf-public-storage", "Storage bucket made public", Severity.HIGH, "Broken access control",
        r"(?:acl\s*=\s*[\"'](?:public-read|public-read-write)[\"']|block_public_acls\s*=\s*false)",
        "A publicly readable bucket exposes everything in it to anyone who guesses the "
        "name — one of the most common sources of large data leaks.",
        "Keep public access blocked and serve files through signed URLs or a CDN.",
        ext=TF,
    ),
    _mk(
        "tf-unencrypted", "Storage or database left unencrypted", Severity.MEDIUM, "Insecure configuration",
        r"(?:encrypted\s*=\s*false|storage_encrypted\s*=\s*false|skip_final_snapshot\s*=\s*true)",
        "Data at rest is unencrypted, so anyone who obtains a disk, snapshot or backup "
        "can read it directly.",
        "Enable encryption at rest (and retain final snapshots for databases).",
        ext=TF,
    ),

    # ---- CI/CD and supply chain -----------------------------------------------
    _mk(
        "ci-pull-request-target", "Workflow runs untrusted code with repository secrets", Severity.CRITICAL, "Supply chain",
        r"pull_request_target",
        "pull_request_target runs with your repository's secrets while checking out a "
        "fork's code. Anyone who opens a pull request can steal every secret the "
        "workflow can see, and push code as the repository.",
        "Use the plain `pull_request` trigger, or never check out the PR head in a "
        "workflow that has access to secrets.",
        paths=r"\.github/workflows/",
    ),
    _mk(
        "ci-script-injection", "Untrusted PR text interpolated into a CI shell script", Severity.HIGH, "Supply chain",
        r"\$\{\{\s*github\.event\.(?:issue|pull_request|comment|head_commit|inputs)\.",
        "GitHub expands this into the shell command before it runs, so a branch or "
        "issue title containing shell syntax executes on your runner with its tokens.",
        "Pass the value through an `env:` variable and reference \"$VAR\" inside the script.",
        paths=r"\.github/workflows/",
    ),
    _mk(
        "ci-unpinned-action", "Third-party action pinned only to a tag", Severity.LOW, "Supply chain",
        r"^\s*-?\s*uses\s*:\s*(?!actions/|github/)\S+@(?:v?\d[\w.]*|main|master)\s*$",
        "A tag can be moved to point at different code. If that account is ever "
        "compromised, the new code runs inside your pipeline with your secrets.",
        "Pin third-party actions to a full commit SHA.",
        paths=r"\.github/workflows/",
    ),
    _mk(
        "ci-secret-echo", "Secret printed in CI output", Severity.HIGH, "Secrets",
        r"(?:echo|print|printf)[^\n]*\$\{\{\s*secrets\.",
        "Anything echoed lands in the build log. Logs are widely readable and are "
        "commonly kept long after the secret should have been rotated.",
        "Never print secrets; pass them through env: and let the tool read them directly.",
        ext=YAML,
    ),

    # ---- Logging and data handling --------------------------------------------
    _mk(
        "logging-secrets", "Credential written to the logs", Severity.MEDIUM, "Secrets",
        r"(?:log(?:ger)?\.\w+|console\.(?:log|error|warn)|print)\s*\([^)]*\b(?:password|passwd|secret|token|api[_-]?key|credit[_-]?card|ssn)\b",
        "Credentials in log files are readable by anyone with log access and are "
        "routinely shipped to third-party log services and kept for years.",
        "Log an identifier instead of the value, and redact sensitive fields before logging.",
    ),
    _mk(
        "py-assert-auth", "Security check written as an assert", Severity.MEDIUM, "Broken access control",
        r"assert\s+[^\n]*(?:is_admin|is_staff|has_perm|authenticated|authoriz|role\s*==|user\.)",
        "Python removes assert statements entirely when run with -O, so this "
        "authorisation check can silently disappear in production.",
        "Use a real conditional that raises or returns a 403.",
        ext=PY,
    ),
    _mk(
        "todo-security", "Unfinished security work left in the code", Severity.LOW, "Insecure configuration",
        r"(?:TODO|FIXME|XXX|HACK)\b[^\n]{0,80}?\b(?:secur|auth|vulnerab|inject|sanitiz|sanitis|escape|validat|permission|csrf|xss|encrypt)",
        "A note in the code says a security control is missing or temporary. These "
        "reliably outlive the sprint they were written in.",
        "Resolve it or track it as an issue with an owner rather than leaving it in the source.",
    ),
]
