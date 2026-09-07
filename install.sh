#!/usr/bin/env sh
# Sentinel CLI installer — one command, no manual virtualenv.
#
#   curl -fsSL https://your-sentinel-site/install.sh | sh   (your Sentinel stamps itself in)
#
# Installs the `sentinel` command (isolated in its own environment, on your PATH)
# and then tells you to run `sentinel login`. Works on Linux and macOS.
#
# Override any of the settings below via the environment, e.g. to install from
# your own fork, or straight from a checkout:
#   SENTINEL_REPO=https://github.com/you/sentinel.git SENTINEL_REF=main sh install.sh
#   SENTINEL_SPEC=~/src/sentinel/backend sh install.sh
set -eu

# --- sentinel:config -------------------------------------------------------
# Defaults. When this script is served over HTTP by the Sentinel web app, this
# whole block is rewritten on the fly so the copy-pasted curl command installs
# from — and points at — the site you actually fetched it from. Every value
# stays overridable from the environment.
SENTINEL_SPEC="${SENTINEL_SPEC:-}"
SENTINEL_REPO="${SENTINEL_REPO:-https://github.com/anshuraj669/sentinel.git}"
SENTINEL_REF="${SENTINEL_REF:-main}"
SENTINEL_WEB_URL="${SENTINEL_WEB_URL:-}"
# --- end sentinel:config ---------------------------------------------------

say() { printf '\033[1;36m›\033[0m %s\n' "$1"; }
die() { printf '\033[1;31m✗ %s\033[0m\n' "$1" >&2; exit 1; }

# Where to install from, most specific first:
#
#  1. SENTINEL_SPEC — set explicitly, or injected by the web app when you fetch
#     this script from a Sentinel running on your own machine (then it points at
#     that checkout, so you install exactly the code you're running).
#  2. The checkout around this file — only when the script is run *as a file*
#     (`sh install.sh`). Piping into `sh` gives us no path to look at, so this
#     check is skipped in that case rather than guessing from the directory you
#     happen to be standing in.
#  3. The public repository.
if [ -n "$SENTINEL_SPEC" ]; then
    [ -e "$SENTINEL_SPEC" ] || [ -z "${SENTINEL_SPEC%%*://*}" ] \
        || die "SENTINEL_SPEC does not exist: $SENTINEL_SPEC"
    SPEC="$SENTINEL_SPEC"
    say "Installing Sentinel from $SPEC"
else
    SCRIPT_DIR=""
    case "${0:-}" in
        */*) SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd 2>/dev/null || echo "") ;;
    esac
    if [ -n "$SCRIPT_DIR" ] && [ -f "$SCRIPT_DIR/backend/pyproject.toml" ]; then
        SPEC="$SCRIPT_DIR/backend"
        say "Installing Sentinel from local checkout ($SPEC)"
    else
        SPEC="git+${SENTINEL_REPO}@${SENTINEL_REF}#subdirectory=backend"
        say "Installing Sentinel from $SENTINEL_REPO ($SENTINEL_REF)"
    fi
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

# Step 1 below is already done for you when this script came from a Sentinel
# site — we know which one, so we can print the real URL instead of a placeholder.
printf '\nNext steps:\n'
printf '  export SENTINEL_WEB_URL=%s   # where your Sentinel lives\n' \
    "${SENTINEL_WEB_URL:-https://your-sentinel-site}"
cat <<'NEXT'
  sentinel login              # log in via your browser, links this terminal to your account
  cd ~/your-project
  sentinel . --code           # deep-scan a whole project you have access to
NEXT
