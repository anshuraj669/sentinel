#!/usr/bin/env bash
#
# Sentinel — Oracle Cloud "Always Free" VM provisioner (Ubuntu 22.04/24.04, ARM64 or x86).
#
# Sets up, on one VM:
#   • Nginx + PHP 8.3-FPM serving the Laravel app (standard scans + REST API)
#   • The Python FastAPI scanning engine as a systemd service on 127.0.0.1:8000
#   • SQLite as the database (persistent on the VM's disk — no external DB needed)
#
# Usage (as root, with the repo already at /opt/sentinel):
#   sudo /opt/sentinel/deploy/oracle/setup.sh [yourdomain.com]
#
# Re-runnable: safe to run again after a `git pull` to update the deployment.
set -euo pipefail

# --- Resolve paths from this script's location (repo root = two levels up) ----
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
APP_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
LARAVEL_DIR="$APP_ROOT/frontend-laravel"
BACKEND_DIR="$APP_ROOT/backend"

DOMAIN="${1:-}"
PHP_VER="8.3"
PHP_SOCK="/run/php/php${PHP_VER}-fpm.sock"

if [[ $EUID -ne 0 ]]; then
  echo "Please run as root:  sudo $0 ${DOMAIN}" >&2
  exit 1
fi
[[ -d "$LARAVEL_DIR" && -d "$BACKEND_DIR" ]] || {
  echo "Expected the repo at $APP_ROOT (with frontend-laravel/ and backend/)." >&2
  exit 1
}

log() { printf '\n\033[1;36m==> %s\033[0m\n' "$*"; }

# set_env KEY VALUE FILE  — update KEY in-place or append it.
set_env() {
  local key="$1" val="$2" file="$3" esc
  esc=$(printf '%s' "$val" | sed -e 's/[\/&]/\\&/g')
  if grep -qE "^${key}=" "$file"; then
    sed -i "s/^${key}=.*/${key}=${esc}/" "$file"
  else
    echo "${key}=${val}" >> "$file"
  fi
}

# --- 1. System packages ------------------------------------------------------
log "Installing system packages"
export DEBIAN_FRONTEND=noninteractive
apt-get update -y
apt-get install -y software-properties-common curl unzip git ca-certificates
# ondrej/php gives a consistent PHP 8.3 across Ubuntu versions (incl. arm64).
add-apt-repository -y ppa:ondrej/php
apt-get update -y
apt-get install -y \
  nginx \
  php${PHP_VER}-fpm php${PHP_VER}-cli php${PHP_VER}-common \
  php${PHP_VER}-sqlite3 php${PHP_VER}-mbstring php${PHP_VER}-xml \
  php${PHP_VER}-curl php${PHP_VER}-bcmath php${PHP_VER}-intl php${PHP_VER}-zip \
  python3 python3-venv python3-pip

# Composer
if ! command -v composer >/dev/null 2>&1; then
  log "Installing Composer"
  curl -sS https://getcomposer.org/installer | php -- --install-dir=/usr/local/bin --filename=composer
fi

# --- 2. Shared internal key (server-to-server auth engine <-> Laravel) --------
KEY_FILE=/etc/sentinel/internal_key
mkdir -p /etc/sentinel
if [[ ! -s "$KEY_FILE" ]]; then
  openssl rand -hex 32 > "$KEY_FILE"
  chmod 600 "$KEY_FILE"
fi
INTERNAL_KEY="$(cat "$KEY_FILE")"

# --- 3. Python scanning engine ----------------------------------------------
log "Setting up the Python engine"
if [[ ! -d "$BACKEND_DIR/.venv" ]]; then
  python3 -m venv "$BACKEND_DIR/.venv"
fi
"$BACKEND_DIR/.venv/bin/pip" install --upgrade pip >/dev/null
"$BACKEND_DIR/.venv/bin/pip" install -e "$BACKEND_DIR"

# Engine environment (read by the systemd unit). SSRF guard stays ON (we do NOT
# set SENTINEL_ALLOW_PRIVATE_TARGETS). No CORS origins => browsers can't call it.
cat > /etc/sentinel/engine.env <<EOF
SENTINEL_INTERNAL_KEY=${INTERNAL_KEY}
# GOOGLE_SAFE_BROWSING_KEY=
EOF
chmod 600 /etc/sentinel/engine.env

log "Installing the engine systemd service"
install -m 644 "$SCRIPT_DIR/sentinel-engine.service" /etc/systemd/system/sentinel-engine.service
sed -i "s#/opt/sentinel#${APP_ROOT}#g" /etc/systemd/system/sentinel-engine.service
systemctl daemon-reload
systemctl enable sentinel-engine
systemctl restart sentinel-engine

# --- 4. Laravel app ----------------------------------------------------------
log "Setting up the Laravel app"
cd "$LARAVEL_DIR"
COMPOSER_ALLOW_SUPERUSER=1 composer install --no-dev --optimize-autoloader --no-interaction

[[ -f .env ]] || cp .env.example .env

# Detect the public address for APP_URL.
PUBLIC_ADDR="$DOMAIN"
if [[ -z "$PUBLIC_ADDR" ]]; then
  PUBLIC_ADDR="$(curl -s -m5 https://api.ipify.org || hostname -I | awk '{print $1}')"
fi

set_env APP_ENV        production                              .env
set_env APP_DEBUG      false                                  .env
set_env APP_URL        "http://${PUBLIC_ADDR}"                .env
set_env SESSION_DRIVER file                                   .env
set_env SESSION_SECURE_COOKIE false                           .env   # flip to true after enabling HTTPS
set_env CACHE_STORE    file                                   .env
set_env QUEUE_CONNECTION sync                                 .env
# SQLite — persistent on the VM's disk; no external DB to run.
set_env DB_CONNECTION  sqlite                                 .env
set_env DB_DATABASE    "${LARAVEL_DIR}/database/database.sqlite" .env
# Talk to the local engine with the shared key.
set_env SENTINEL_API_URL      "http://127.0.0.1:8000"         .env
set_env SENTINEL_INTERNAL_KEY "${INTERNAL_KEY}"               .env

touch "${LARAVEL_DIR}/database/database.sqlite"

grep -q '^APP_KEY=base64:' .env || php artisan key:generate --force

log "Running migrations"
php artisan migrate --force

# Permissions: www-data (php-fpm + nginx + the engine) must write storage, cache,
# and the SQLite file/dir.
chown -R www-data:www-data "$LARAVEL_DIR/storage" "$LARAVEL_DIR/bootstrap/cache" "$LARAVEL_DIR/database"
find "$LARAVEL_DIR/storage" "$LARAVEL_DIR/bootstrap/cache" -type d -exec chmod 775 {} \;

# Cache config + views. NOTE: we deliberately skip `route:cache` because the web
# routes use closures (which can't be serialized) — `php artisan optimize` would fail.
php artisan config:clear
php artisan config:cache
php artisan view:cache

# --- 5. Nginx ----------------------------------------------------------------
log "Configuring Nginx"
SERVER_NAME="${DOMAIN:-_}"
sed -e "s#__ROOT__#${LARAVEL_DIR}/public#g" \
    -e "s#__SERVER_NAME__#${SERVER_NAME}#g" \
    -e "s#__PHP_SOCK__#${PHP_SOCK}#g" \
    "$SCRIPT_DIR/nginx.conf" > /etc/nginx/sites-available/sentinel
ln -sf /etc/nginx/sites-available/sentinel /etc/nginx/sites-enabled/sentinel
rm -f /etc/nginx/sites-enabled/default
nginx -t
systemctl enable nginx
systemctl restart nginx

# --- 6. Open the OS firewall (Oracle Ubuntu images block inbound by default) --
# The cloud-level VCN Security List must ALSO allow 80/443 — see DEPLOY.md.
log "Opening ports 80/443 in the host firewall"
if command -v iptables >/dev/null 2>&1; then
  iptables -C INPUT -p tcp --dport 80 -j ACCEPT 2>/dev/null || iptables -I INPUT 6 -p tcp --dport 80 -j ACCEPT
  iptables -C INPUT -p tcp --dport 443 -j ACCEPT 2>/dev/null || iptables -I INPUT 6 -p tcp --dport 443 -j ACCEPT
  command -v netfilter-persistent >/dev/null 2>&1 && netfilter-persistent save || true
fi

cat <<DONE

============================================================
 Sentinel is deployed.

 App:    http://${PUBLIC_ADDR}
 Engine: 127.0.0.1:8000 (internal only)  ·  systemd: sentinel-engine

 NEXT STEPS
 1. In the Oracle console, add VCN Security List ingress rules for
    TCP 80 and 443 (0.0.0.0/0). Without this you can't reach the site.
 2. Point a domain's A record at this VM's public IP, then enable HTTPS:
       sudo apt install -y certbot python3-certbot-nginx
       sudo certbot --nginx -d ${DOMAIN:-yourdomain.com}
    Then flip the secure cookie on:
       cd ${LARAVEL_DIR}
       sed -i 's/^SESSION_SECURE_COOKIE=.*/SESSION_SECURE_COOKIE=true/' .env
       sed -i 's#^APP_URL=.*#APP_URL=https://${DOMAIN:-yourdomain.com}#' .env
       php artisan config:cache
 3. Create your admin account (no default creds are seeded):
       php artisan tinker --execute="\\\$u=App\\Models\\User::create(['email'=>'you@example.com','password'=>'CHANGE-ME-strong','name'=>'Admin']); \\\$u->forceFill(['role'=>'admin','is_super'=>true])->save();"

 Logs:   sudo journalctl -u sentinel-engine -f   ·   /var/log/nginx/error.log
============================================================
DONE
