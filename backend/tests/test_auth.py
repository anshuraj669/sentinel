"""Tests for CLI account auth: argv routing, credential storage & precedence.

The browser loopback login itself isn't unit-tested (it needs a browser and the
web app); these cover the deterministic pieces around it."""
import os
import stat

from sentinel import auth
from sentinel.cli import _route_argv


def test_route_argv_sends_bare_url_to_scan():
    assert _route_argv(["example.com"]) == ["scan", "example.com"]
    assert _route_argv(["example.com", "--json"]) == ["scan", "example.com", "--json"]
    assert _route_argv([".", "--code"]) == ["scan", ".", "--code"]
    assert _route_argv(["--code", "."]) == ["scan", "--code", "."]


def test_route_argv_leaves_named_commands_and_help():
    for cmd in (["scan", "x"], ["login"], ["logout"], ["whoami"], ["--help"], ["-h"], []):
        assert _route_argv(cmd) == cmd


def test_config_roundtrip_is_owner_only(tmp_path, monkeypatch):
    monkeypatch.setenv("SENTINEL_CONFIG_DIR", str(tmp_path / "cfg"))
    monkeypatch.delenv("SENTINEL_TOKEN", raising=False)
    monkeypatch.delenv("SENTINEL_WEB_URL", raising=False)

    assert auth.get_credentials() is None  # nothing stored yet

    auth.save_config({"base_url": "https://x.test", "token": "stnl_abc", "email": "a@b.c"})
    mode = stat.S_IMODE(os.stat(auth.config_path()).st_mode)
    assert mode == 0o600  # tokens are secrets — must not be world/group readable

    creds = auth.get_credentials()
    assert creds and creds.token == "stnl_abc"
    assert creds.base_url == "https://x.test" and creds.email == "a@b.c"

    auth.logout()  # clears local config (server revoke is best-effort)
    assert auth.get_credentials() is None


def test_env_overrides_stored_config(tmp_path, monkeypatch):
    monkeypatch.setenv("SENTINEL_CONFIG_DIR", str(tmp_path / "cfg"))
    auth.save_config({"base_url": "https://stored.test", "token": "stnl_stored"})

    monkeypatch.setenv("SENTINEL_TOKEN", "stnl_env")
    monkeypatch.setenv("SENTINEL_WEB_URL", "https://env.test/")

    creds = auth.get_credentials()
    assert creds.token == "stnl_env"            # env token wins
    assert creds.base_url == "https://env.test"  # and trailing slash is stripped
