# Security

No software is "invulnerable to any attack" — that's not an achievable state.
What this document records is the threat model Sentinel defends against, the
hardening that's in place, and the residual risks you must own when you deploy.

Because Sentinel is itself a tool that fetches attacker-influenced URLs and runs
active probes, its own attack surface matters more than most apps'.

## Hardening in place

### Backend scanning engine (Python / FastAPI)

- **SSRF guard on every hop.** `core/netguard.py` blocks any host that resolves
  to a private, loopback, link-local (incl. cloud metadata `169.254.169.254`),
  reserved, multicast or unspecified address. It is enforced:
  - up front on the target (covers the **CLI**, which previously had no guard),
  - on **every redirect hop and every crawled link** via an httpx request hook,
    so a target can't `3xx`-bounce or link the scanner into your internal
    network.
  Scanning a private host requires an explicit opt-in (`allow_private=True` /
  `SENTINEL_ALLOW_PRIVATE_TARGETS=1`); the HTTP API never enables it.
- **CORS is closed by default.** The engine is for server-to-server calls from
  the Laravel app. Set `SENTINEL_CORS_ORIGINS` (comma-separated) only if a
  browser genuinely needs to call it. (Previously `allow_origins=["*"]`.)
- **Optional shared secret.** Set `SENTINEL_INTERNAL_KEY` on the engine and in
  Laravel; the engine then rejects calls without the matching `X-Internal-Key`.
- **Deep mode is authorization-gated and budgeted** (`max_requests`,
  concurrency cap, non-destructive probes only).

### Frontend (Laravel / Livewire)

- **Privilege fields are not mass-assignable.** `role` and `is_super` were
  removed from `User`'s fillable set, so they can never be set from request
  input. They're assigned only in trusted code (seeders, `Admin\Users`).
- **Login is rate-limited** (`RateLimiter`, 5 attempts per email+IP) to blunt
  credential brute-forcing and registration spam.
- **Admin actions re-verify authorization in-component.** Each `Admin\*`
  Livewire component has a `boot()` guard (`abort_unless(... isAdmin())`), so
  every Livewire AJAX update re-checks admin — not just the initial page route.
- Per-user scan history is already scoped via `Auth::user()->scans()` (no IDOR).
- Passwords are bcrypt-hashed (`hashed` cast, `BCRYPT_ROUNDS=12`); logout
  invalidates the session and rotates the CSRF token; login regenerates the
  session.

## Residual risks you must own

- **DNS rebinding.** The SSRF guard resolves a host, then httpx resolves again
  to connect — a hostile resolver could return a public IP to the guard and a
  private IP to the connection. To fully close this, pin the resolved IP for the
  connection (custom transport) or run the engine in a network namespace with no
  route to internal ranges. Network-level egress filtering is the robust control.
- **TLS verification is intentionally disabled** for *scan targets* (`verify=
  False`) so a bad cert doesn't abort the audit — the TLS check reports cert
  problems separately. This is correct for the scanner's job but means the
  engine must only ever talk to targets, never be repurposed as a generic proxy.
- **Production config is your responsibility.** Before deploying:
  - set `APP_DEBUG=false` and `APP_ENV=production` (the committed `.env` is a
    local-dev default with `APP_DEBUG=true`),
  - rotate `APP_KEY`, DB credentials, and **change the seeded demo/admin
    passwords** (`admin12345` / `demo12345` are for local use only — don't seed
    them in production),
  - serve over HTTPS and set `SESSION_SECURE_COOKIE=true`,
  - set `SENTINEL_INTERNAL_KEY` and keep the engine off the public internet.

## Reporting

If you find a vulnerability in Sentinel itself, please report it privately
rather than opening a public issue.
