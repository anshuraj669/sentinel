# Sentinel scanner (CLI + engine)

This package is the **stateless Python scanning engine** behind Sentinel — a
one-click website security auditor for small businesses. It ships:

- the **`sentinel` command-line tool** (standard scans, deep/active scans, and
  offline `--code` static + dependency + git-history analysis), and
- the **FastAPI scanning service** (`sentinel.api.main:app`) the Laravel web app
  calls over HTTP.

## Install the CLI globally (pipx — recommended)

```bash
pipx install ./backend           # from a checkout, or:
pipx install 'git+https://github.com/<you>/sentinel.git#subdirectory=backend'
```

That puts a `sentinel` command on your PATH, isolated in its own virtualenv —
the same way tools like `claude` or `ruff` are installed.

```bash
sentinel login                                         # link this terminal to your account
sentinel .                                             # deep-scan the current project
sentinel ./path/to/project                             # deep-scan a specific directory
sentinel . --fail-on high                              # non-zero exit in CI on High+ findings
sentinel . --json                                      # machine-readable
```

The terminal does **one** thing: deep-scan a project you have access to (code,
dependencies and git history). It can't be pointed at a live website — passive
website scanning lives in the web app and REST API.

## Install for development (editable)

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"          # includes pytest
pytest
```

## Run the scanning API

```bash
uvicorn sentinel.api.main:app --reload --port 8000     # docs at /docs
```

See the full project [README](../README.md) for the account-login flow, the
`--code` project scanner, safety, and deployment details.
