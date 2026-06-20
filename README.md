# Sentinel — one-click website security audit

Sentinel is a security auditor for small businesses that don't have a security
team. Paste your website address, click **Scan**, and get a plain-language
report of what's wrong and exactly how to fix it.

Because it scans your **live website over HTTP/TLS** (black-box), it works on
any site no matter what framework or language it's built in — WordPress, Shopify,
Django, Rails, a custom Node app, plain HTML, anything with a URL.

> **Standard scans run in the web app; deep scans run from the CLI.**
> The website (and dashboard) perform safe, passive **standard** scans for any
> URL. **Deep, active vulnerability testing is done from the terminal** — the CLI
> (`sentinel <site> --deep`) — not the browser, because it actively attacks the
> target. The CLI first makes you prove you own the domain, so it can't be pointed
> at sites you don't control.

> ⚠️ Only scan websites you own or have permission to test.

## What it checks

| Area | Examples |
|------|----------|
| **Encryption** | HTTPS enforced, valid & current TLS certificate, no weak protocols |
| **Security headers** | CSP, HSTS, clickjacking, MIME-sniffing, referrer/permissions policy |
| **Exposed files** | `.env`, `.git`, database dumps, backups, config files left public |
| **Cookies** | Missing `Secure` / `HttpOnly` / `SameSite` flags |
| **Information leaks** | Server/version disclosure, debug error pages, secret HTML comments |
| **Injection** | Reflected-input / possible XSS, open redirects (safe, non-destructive) |
| **Malware** | Crypto-miner & obfuscated-script heuristics, optional Google Safe Browsing |
| **Other** | Directory listing, mixed content, dangerous CORS |

Every finding comes with a severity, a plain-language explanation, and a concrete
fix.

### Deep scan (active testing) — CLI only

Deep mode is run from the **command line** (`sentinel <site> --deep`), not the
web app. It **crawls** your site to discover pages, forms and parameters, then
**actively attacks** each one with non-destructive payloads to confirm real,
exploitable vulnerabilities:

| Deep check | What it proves |
|------------|----------------|
| **SQL injection** | error-, boolean- and time-based detection |
| **Cross-site scripting (XSS)** | reflected payloads survive unescaped |
| **OS command injection** | input reaches the system shell (timing proof) |
| **Path traversal / LFI** | `../` reads files outside the web root |
| **Template injection (SSTI)** | server evaluates injected expressions |
| **CRLF / header injection** | newlines inject response headers |
| **CSRF** | state-changing forms with no anti-forgery token |
| **Outdated JS libraries** | known-vulnerable jQuery/Angular/Bootstrap versions |

**Responsible-use guarantees:**

- **Non-destructive only.** Probes *detect* flaws — they never run `DROP`/`DELETE`,
  `rm`, write files, or exfiltrate data. Timing tests use a single short `sleep`.
- **No DoS, no brute-force, no mass-targeting.** A hard request budget
  (`max_requests`) and concurrency cap keep it polite.
- **Not available in the web app.** Deep scanning is exposed only through the CLI
  (`--deep`), so casual/anonymous users of the website can't launch active attacks.
- **Ownership-gated (not just a checkbox).** The CLI deep scan requires *proof you
  control the domain*, by **either** method:
  - **DNS TXT (stronger)** — publish a `sentinel-verify=<token>` TXT record on the
    domain. Proves control of the whole domain.
  - **Well-known file** — serve `<token>` at
    `https://yoursite/.well-known/sentinel-verify-<token>.txt`.

  The engine re-checks the proof **live at scan time** (DNS lookup and/or file
  fetch) before doing anything intrusive. An attacker can't make a domain they
  don't control publish their token, so deep scan only runs against domains the
  caller actually owns. The SSRF guard still blocks internal/loopback targets.

> ⚠️ Only run deep mode against sites you own or have explicit written permission
> to test. Active scanning of systems you don't control may be illegal.

## Accounts & dashboard

Accounts, authentication and scan history all live in the **Laravel + MySQL**
app. The Python service is a **stateless scanning engine** — it just runs a scan
and returns the report; it stores nothing.

- **Auth:** Laravel session auth against the `users` table. Passwords are bcrypt
  hashed (Laravel's `hashed` cast).
- **Per-user history:** every scan is saved to the MySQL `scans` table and is only
  visible to the user who ran it (admins can see all).
- The Laravel app shows a login screen, then a dashboard with a **standard** scan
  bar and a history sidebar. (Deep scanning isn't offered in the web UI — it's
  CLI-only; the dashboard links users to the CLI for it.)

### Seeded accounts

`php artisan migrate:fresh --seed` creates two accounts:

| Role | Email | Password |
|------|-------|----------|
| **Admin** (super-admin) | `admin@sentinel.test` | `admin12345` |
| **Demo** (user) | `demo@sentinel.test` | `demo12345` |

(Seeders: `database/seeders/AdminUserSeeder.php` and `DemoUserSeeder.php`.)

### Roles: user vs admin

Every account has a **role** (`user` or `admin`); admins also have an `is_super`
flag.

- **User** → the standard dashboard: run scans, view their own history.
- **Admin** → an extra dashboard with full controls:
  - **Overview** — platform stats (users, scans, deep scans, average score, grade
    distribution).
  - **Users** — list every account, promote/demote roles, delete users.
  - **All scans** — view and delete *any* user's scan reports.
  - **Scanner** — the normal scan tool (admins can scan too).

The seeded admin is the **super-admin**: only a super-admin can create/promote
other admins, and the super-admin can't be demoted or deleted (prevents lockout).
The `sentinel.admin` middleware guards `/admin/*` routes.

## Architecture

```
backend/sentinel/        # Python: STATELESS scanning engine
  core/                  # framework-agnostic scanning library
    checks/              # one module per check (+ checks/active/ for deep mode)
    crawler.py           # same-origin crawler (deep mode)
    scanner.py           # orchestrator
  api/main.py            # FastAPI: POST /api/scan -> ScanResult (no auth/DB)
  cli.py                 # command-line tool

frontend-laravel/        # Laravel + Livewire: UI + accounts + history (MySQL)
  app/Models/            # User, Scan (Eloquent)
  app/Livewire/          # Login, Scanner, Admin\{Overview,Users,Scans}
  app/Services/SentinelApi.php   # calls the Python scanner
  database/{migrations,seeders}/
```

The Python core has no web/auth/DB dependency — the CLI, the scan API and the
Laravel UI all sit on top of the same `scan()` function. Laravel owns all state
in MySQL and calls the scanner over HTTP (optionally with a shared
`SENTINEL_INTERNAL_KEY` header for server-to-server auth).

## Quick start

### Backend

```bash
cd backend
python3 -m venv .venv && source .venv/bin/activate
pip install -e .
```

**CLI:**

```bash
sentinel https://example.com           # pretty report (standard checks)
sentinel example.com --json            # machine-readable
sentinel example.com --fail-on high    # exit non-zero in CI if High+ issues
sentinel mysite.com --deep --verify-token=<token>   # deep scan (needs ownership proof)
sentinel mysite.com --deep --yes --verify-token=<token>   # also skip the confirm prompt
```

Deep mode needs `--verify-token=<token>`. Prove control of the domain either by
serving that token at `/.well-known/sentinel-verify-<token>.txt`, **or** by
publishing a `sentinel-verify=<token>` DNS TXT record — the engine checks both
before running active tests.

**Scan your local codebase (`--code`):**

Point Sentinel at a local repo to statically analyse the *source code* for
vulnerabilities and get fix suggestions — no website or deployment needed. This
runs entirely offline and read-only (it never executes your code or makes
network calls), so no ownership verification is required: it's your machine.

```bash
sentinel . --code                      # scan the current repo
sentinel ./path/to/project --code      # scan a specific directory
sentinel . --code --json               # machine-readable output
sentinel . --code --fail-on high       # exit non-zero in CI on High+ findings
```

It flags issues like hardcoded secrets/keys, SQL & command injection, `eval`/
unsafe deserialization, XSS sinks (`innerHTML`, `dangerouslySetInnerHTML`,
unescaped templates), debug mode left on, disabled TLS verification, wildcard
CORS, and weak hashing (MD5/SHA1) — across Python, PHP, JS/TS and config files.
Each finding includes the `file:line`, a plain-language explanation, and a fix.
Secrets are redacted in the output, and `node_modules`/`vendor`/`.venv`/build
artifacts and lock/binary files are skipped automatically.

**Scanner API** (stateless engine — Laravel calls this):

```bash
uvicorn sentinel.api.main:app --reload --port 8000
# Standard:  POST /api/scan    {"url": "https://example.com"}
# Deep:      POST /api/scan    {"url": "https://example.com", "deep": true, "authorized": true, "verification_token": "<token>"}
#            (the target must serve <token> at /.well-known/sentinel-verify-<token>.txt)
# Verify:    POST /api/verify  {"url": "https://example.com", "token": "<token>"}
#            -> {"verified": bool, "method": "file"|"dns"|null, "path": "...", "dns_record": "sentinel-verify=<token>"}
# Optional:  set SENTINEL_INTERNAL_KEY and send it as the X-Internal-Key header
# docs at http://localhost:8000/docs
```

### Frontend — Laravel + Livewire (MySQL)

The UI is a **Laravel + Livewire** app (server-rendered PHP, reactive without
hand-written JS). It owns all data in **MySQL** and calls the Python scanner.

```bash
cd frontend-laravel
composer install
# configure .env: DB_* (MySQL) and SENTINEL_API_URL=http://localhost:8000
php artisan key:generate          # if APP_KEY is missing
php artisan migrate --seed        # create tables + seed admin/demo accounts
php artisan serve --port 8090     # open http://localhost:8090
```

It uses **Livewire components** (no controllers): `Auth\Login`, `Scanner`, and
`Admin\{Overview,Users,Scans}`, with Eloquent `User`/`Scan` models. Auth is
Laravel's session guard; `App\Services\SentinelApi` calls the scanner over HTTP;
`auth` + `sentinel.admin` middleware guard the routes. Needs PHP 8.2+, Composer,
and a MySQL database.

Set `GOOGLE_SAFE_BROWSING_KEY` in the backend environment to enable the
reputable-blocklist check.

## REST API (use it from the terminal)

The Laravel app exposes a token-authenticated JSON API under `/api/v1`, so you
can drive Sentinel from a script or the terminal. It uses the same accounts and
scan history as the web app. (The Python engine stays internal — the API calls
it for you.)

The API performs **standard scans only** — deep (active) scanning is **CLI-only**
(`sentinel <site> --deep`), so active attacks can't be launched over HTTP. Sending
`deep=1` to the API returns `422` pointing you to the CLI.

Auth is a personal access token sent as `Authorization: Bearer <token>`.

```bash
BASE=http://localhost:8090

# 1. Get a token (or POST /api/v1/register to create an account + token)
TOKEN=$(curl -s -X POST $BASE/api/v1/tokens \
  -d 'email=demo@sentinel.test&password=demo12345' | jq -r .token)

# 2. Run a standard scan
curl -s -X POST $BASE/api/v1/scans \
  -H "Authorization: Bearer $TOKEN" -d 'url=example.com' | jq '.result.grade, .result.score'

# 3. List / fetch / delete your scans
curl -s $BASE/api/v1/scans            -H "Authorization: Bearer $TOKEN"
curl -s $BASE/api/v1/scans/123        -H "Authorization: Bearer $TOKEN"
curl -s -X DELETE $BASE/api/v1/scans/123 -H "Authorization: Bearer $TOKEN"

# Deep scanning is not available here — use the CLI:
#   sentinel mysite.com --deep --verify-token=<token>
```

| Method & path | Auth | What it does |
|---|---|---|
| `POST /api/v1/register` | — | Create an account, returns a token |
| `POST /api/v1/tokens` | — | Email+password → new token |
| `GET /api/v1/me` | token | Current account |
| `DELETE /api/v1/tokens/current` | token | Revoke the current token |
| `GET /api/v1/scans` | token | List your scans (paginated) |
| `POST /api/v1/scans` | token | Run a **standard** scan (`deep=1` is rejected — use the CLI) |
| `GET /api/v1/scans/{id}` | token | One scan report (yours only) |
| `DELETE /api/v1/scans/{id}` | token | Delete a scan |

Tokens are stored hashed; the plaintext (prefixed `stnl_`) is shown once, and the
public endpoints are rate-limited. Deep/active vulnerability scanning lives only
in the CLI, which verifies you own the domain before testing.

## Deploy (free)

Run the whole app for free on an Oracle Cloud **Always Free** VM (Nginx + PHP-FPM
for Laravel, the FastAPI engine as a `systemd` service, SQLite for storage — no
cold starts, no external DB). A ready-to-run kit lives in
[`deploy/oracle/`](deploy/oracle/):

```bash
sudo git clone <your-repo-url> /opt/sentinel
sudo bash /opt/sentinel/deploy/oracle/setup.sh yourdomain.com
```

It installs everything, configures the services, sets production env (debug off,
fresh `APP_KEY`, a shared internal key), runs migrations, and prints the next
steps (HTTPS via certbot, creating your admin). Full walkthrough — including the
Oracle firewall rules you must add — is in
[`deploy/oracle/DEPLOY.md`](deploy/oracle/DEPLOY.md).

## Safety & scope

- All active checks are **non-destructive**: GET-only probes and a single benign,
  inert marker for the XSS/redirect tests. Nothing is submitted, written, or
  deleted.
- The API refuses to scan private/loopback/internal addresses (SSRF guard).
- Heuristic checks (malware, XSS) are flagged as *possible* and recommend manual
  confirmation.
