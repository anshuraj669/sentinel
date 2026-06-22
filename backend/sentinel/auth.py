"""Account login for the CLI — the "log in on the website, use it in your
terminal" flow (like Claude Code).

`sentinel login` opens your browser to the Sentinel website's consent page. Once
you approve, the website hands a personal access token back to the CLI over a
*loopback* redirect (`http://127.0.0.1:<port>/callback`) — the token only ever
travels to localhost, never to a third party. We store it in
``~/.sentinel/config.json`` (owner-only) and send it as a Bearer token so scans
you run anywhere on your machine sync to your account's history.
"""
from __future__ import annotations

import json
import os
import secrets
import socket
import threading
import webbrowser
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlparse

import httpx

DEFAULT_WEB_URL = os.environ.get("SENTINEL_WEB_URL", "http://localhost:8090")
_LOGIN_TIMEOUT = 300  # seconds to wait for the browser approval


class AuthError(Exception):
    """Login / credential problems surfaced to the user."""


# --------------------------------------------------------------------------- #
# Credential storage
# --------------------------------------------------------------------------- #

def config_dir() -> Path:
    return Path(os.environ.get("SENTINEL_CONFIG_DIR", Path.home() / ".sentinel"))


def config_path() -> Path:
    return config_dir() / "config.json"


def load_config() -> dict:
    try:
        return json.loads(config_path().read_text())
    except (OSError, ValueError):
        return {}


def save_config(cfg: dict) -> None:
    d = config_dir()
    d.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(d, 0o700)
    except OSError:
        pass
    path = config_path()
    path.write_text(json.dumps(cfg, indent=2))
    try:
        os.chmod(path, 0o600)  # tokens are secrets — keep them owner-only
    except OSError:
        pass


def clear_config() -> None:
    try:
        config_path().unlink()
    except OSError:
        pass


@dataclass
class Credentials:
    base_url: str
    token: str
    email: str | None = None


def get_credentials() -> Credentials | None:
    """Resolve credentials from env vars first, then the stored config."""
    token = os.environ.get("SENTINEL_TOKEN")
    base = os.environ.get("SENTINEL_WEB_URL")
    cfg = load_config()
    token = token or cfg.get("token")
    base = (base or cfg.get("base_url") or DEFAULT_WEB_URL).rstrip("/")
    if not token:
        return None
    return Credentials(base_url=base, token=token, email=cfg.get("email"))


# --------------------------------------------------------------------------- #
# Loopback login flow
# --------------------------------------------------------------------------- #

_SUCCESS_HTML = (
    "<!doctype html><meta charset=utf-8><title>Sentinel</title>"
    "<style>body{font-family:system-ui;background:#0b1020;color:#e6eaf2;"
    "display:grid;place-items:center;height:100vh;margin:0}div{text-align:center}"
    "h1{font-size:22px}p{color:#9aa4b2}</style>"
    "<div><h1>&#x1F6E1;&#xFE0F; You're signed in</h1>"
    "<p>The Sentinel CLI is now connected to your account.<br>"
    "You can close this tab and return to your terminal.</p></div>"
)
_ERROR_HTML = (
    "<!doctype html><meta charset=utf-8><title>Sentinel</title>"
    "<style>body{font-family:system-ui;background:#0b1020;color:#e6eaf2;"
    "display:grid;place-items:center;height:100vh;margin:0}div{text-align:center}"
    "p{color:#9aa4b2}</style>"
    "<div><h1>Login cancelled</h1><p>You can close this tab and try again.</p></div>"
)


class _CallbackServer(HTTPServer):
    allow_reuse_address = True
    received: dict | None = None
    done: threading.Event


def _make_handler():
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            parsed = urlparse(self.path)
            if parsed.path != "/callback":
                self.send_response(404)
                self.end_headers()
                return
            params = {k: v[0] for k, v in parse_qs(parsed.query).items()}
            self.server.received = params  # type: ignore[attr-defined]
            ok = "token" in params and "error" not in params
            body = (_SUCCESS_HTML if ok else _ERROR_HTML).encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            self.server.done.set()  # type: ignore[attr-defined]

        def log_message(self, *args):  # silence stdlib request logging
            pass

    return Handler


def login(web_url: str | None = None, *, open_browser: bool = True) -> Credentials:
    """Run the browser loopback login and persist the resulting token."""
    base = (web_url or os.environ.get("SENTINEL_WEB_URL") or load_config().get("base_url")
            or DEFAULT_WEB_URL).rstrip("/")

    server = _CallbackServer(("127.0.0.1", 0), _make_handler())
    server.done = threading.Event()
    port = server.server_address[1]
    state = secrets.token_urlsafe(24)

    params = {"port": port, "state": state, "device": socket.gethostname()[:60]}
    authorize_url = f"{base}/cli/authorize?{urlencode(params)}"

    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        opened = webbrowser.open(authorize_url) if open_browser else False
        if not opened:
            print(f"Open this URL in your browser to sign in:\n  {authorize_url}")
        if not server.done.wait(timeout=_LOGIN_TIMEOUT):
            raise AuthError("Timed out waiting for you to approve the login in your browser.")
    finally:
        server.shutdown()

    received = server.received or {}
    if received.get("error"):
        raise AuthError(f"Login was declined ({received['error']}).")
    if received.get("state") != state:
        raise AuthError("Login failed: state mismatch (possible CSRF). Please retry.")
    token = received.get("token")
    if not token:
        raise AuthError("Login failed: no token was returned.")

    email = _fetch_email(base, token)
    save_config({"base_url": base, "token": token, "email": email})
    return Credentials(base_url=base, token=token, email=email)


def _fetch_email(base_url: str, token: str) -> str | None:
    try:
        resp = httpx.get(
            f"{base_url}/api/v1/me",
            headers={"Authorization": f"Bearer {token}"},
            timeout=10.0,
        )
        if resp.status_code == 200:
            return resp.json().get("email")
    except httpx.HTTPError:
        pass
    return None


def whoami() -> dict | None:
    creds = get_credentials()
    if not creds:
        return None
    try:
        resp = httpx.get(
            f"{creds.base_url}/api/v1/me",
            headers={"Authorization": f"Bearer {creds.token}"},
            timeout=10.0,
        )
    except httpx.HTTPError as exc:
        raise AuthError(f"Could not reach {creds.base_url}: {exc}") from exc
    if resp.status_code == 401:
        return None
    if resp.status_code != 200:
        raise AuthError(f"Unexpected response from server ({resp.status_code}).")
    return resp.json()


def logout() -> None:
    """Revoke the token server-side (best effort) and delete it locally."""
    creds = get_credentials()
    if creds:
        try:
            httpx.delete(
                f"{creds.base_url}/api/v1/tokens/current",
                headers={"Authorization": f"Bearer {creds.token}"},
                timeout=10.0,
            )
        except httpx.HTTPError:
            pass
    clear_config()


def sync_result(result: dict, *, profile: str, target: str) -> int | None:
    """Save a locally-run scan into the logged-in user's history. Returns the id."""
    creds = get_credentials()
    if not creds:
        return None
    try:
        resp = httpx.post(
            f"{creds.base_url}/api/v1/scans/import",
            headers={"Authorization": f"Bearer {creds.token}"},
            json={"result": result, "profile": profile, "target": target},
            timeout=20.0,
        )
    except httpx.HTTPError as exc:
        raise AuthError(f"Could not sync to {creds.base_url}: {exc}") from exc
    if resp.status_code == 401:
        raise AuthError("Your saved login has expired. Run `sentinel login` again.")
    if resp.status_code not in (200, 201):
        raise AuthError(f"Sync failed ({resp.status_code}).")
    return resp.json().get("id")
