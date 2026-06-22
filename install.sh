#!/usr/bin/env sh
# Sentinel CLI installer — one command, no manual virtualenv.
#
#   curl -fsSL https://YOURDOMAIN/install.sh | sh
#
# Installs the `sentinel` command (isolated in its own environment, on your PATH)
# and then tells you to run `sentinel login`. Works on Linux and macOS.
#
# Override the source if you're installing from your own fork/host:
#   SENTINEL_REPO=https://github.com/you/sentinel.git SENTINEL_REF=main sh install.sh
set -eu

SENTINEL_REPO="${SENTINEL_REPO:-https://github.com/your-org/sentinel.git}"
SENTINEL_REF="${SENTINEL_REF:-main}"
SPEC="git+${SENTINEL_REPO}@${SENTINEL_REF}#subdirectory=backend"

say() { printf '\033[1;36m›\033[0m %s\n' "$1"; }
die() { printf '\033[1;31m✗ %s\033[0m\n' "$1" >&2; exit 1; }

# If we're inside the repo already, install from the local checkout instead.
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd 2>/dev/null || echo "")
if [ -n "$SCRIPT_DIR" ] && [ -f "$SCRIPT_DIR/backend/pyproject.toml" ]; then
    SPEC="$SCRIPT_DIR/backend"
    say "Installing Sentinel from local checkout ($SPEC)"
else
    say "Installing Sentinel from $SENTINEL_REPO ($SENTINEL_REF)"
fi

command -v python3 >/dev/null 2>&1 || die "python3 is required (3.10+). Please install it first."

# Prefer pipx (isolated, clean upgrades). Fall back to uv, then pip --user.
if command -v pipx >/dev/null 2>&1; then
    say "Using pipx"
    pipx install --force "$SPEC"
elif command -v uv >/dev/null 2>&1; then
    say "Using uv"
    uv tool install --force "$SPEC"
else
    say "pipx not found — bootstrapping it"
    if python3 -m pip install --user pipx >/dev/null 2>&1 \
       || python3 -m pip install --user --break-system-packages pipx >/dev/null 2>&1; then
        python3 -m pipx ensurepath >/dev/null 2>&1 || true
        python3 -m pipx install --force "$SPEC"
    else
        say "Falling back to pip --user"
        python3 -m pip install --user "$SPEC" 2>/dev/null \
            || python3 -m pip install --user --break-system-packages "$SPEC" \
            || die "Install failed. Install pipx manually (https://pipx.pypa.io) and retry."
    fi
fi

printf '\n\033[1;32m✓ Installed.\033[0m\n'
if ! command -v sentinel >/dev/null 2>&1; then
    say "Open a new terminal (or run: pipx ensurepath) so 'sentinel' is on your PATH."
fi
cat <<'NEXT'

Next steps:
  export SENTINEL_WEB_URL=https://your-sentinel-site   # where your Sentinel lives
  sentinel login              # log in via your browser, links this terminal to your account
  cd ~/your-project
  sentinel . --code           # deep-scan a whole project you have access to
NEXT
