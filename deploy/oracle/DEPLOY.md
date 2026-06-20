# Deploy Sentinel free on an Oracle Cloud "Always Free" VM

This runs the whole app on one Always-Free VM (no cold starts, free forever):

- **Nginx + PHP 8.3-FPM** → the Laravel dashboard + REST API
- **FastAPI engine** → a `systemd` service on `127.0.0.1:8000` (internal only)
- **SQLite** → the database, a file on the VM's disk (persistent; nothing extra to run)

> Deep scans stay **CLI-only** — users run `sentinel <site> --deep` locally. The
> deployed site serves standard scans + the REST API.

## 1. Create the VM
- Oracle Cloud → **Compute → Instances → Create**.
- Shape: an **Always Free** one — `VM.Standard.A1.Flex` (Ampere ARM, e.g. 1 OCPU / 6 GB) or `VM.Standard.E2.1.Micro`.
- Image: **Ubuntu 22.04 or 24.04**. Add your SSH key.

## 2. Open the firewall (two layers — both required)
**a) Cloud (VCN Security List):** Networking → your VCN → Security Lists → default →
**Add Ingress Rules**: Source `0.0.0.0/0`, IP Protocol TCP, destination ports **80** and **443**.
*(Skipping this is the #1 reason the site is unreachable.)*
**b) Host firewall:** handled automatically by `setup.sh`.

## 3. Put the code on the VM
SSH in (`ssh ubuntu@<public-ip>`), then either clone or upload to **`/opt/sentinel`**
(use `/opt` — Nginx can't traverse files under `/home`):

```bash
sudo git clone <your-repo-url> /opt/sentinel
# — or from your laptop:  rsync -az --exclude .venv --exclude vendor \
#       ./real-problems/ ubuntu@<ip>:/tmp/sentinel && sudo mv /tmp/sentinel /opt/sentinel
```

## 4. Run the provisioner
```bash
sudo bash /opt/sentinel/deploy/oracle/setup.sh yourdomain.com
#   (omit the domain to deploy on the bare IP over HTTP)
```
It installs everything, configures Nginx + the engine service, sets production env
(`APP_DEBUG=false`, fresh `APP_KEY`, SQLite, a shared `SENTINEL_INTERNAL_KEY`),
runs migrations, and prints the next steps.

## 5. HTTPS (free, recommended)
Point a domain's **A record** at the VM's public IP, then:
```bash
sudo apt install -y certbot python3-certbot-nginx
sudo certbot --nginx -d yourdomain.com
# turn on secure cookies now that you have TLS:
cd /opt/sentinel/frontend-laravel
sudo sed -i 's/^SESSION_SECURE_COOKIE=.*/SESSION_SECURE_COOKIE=true/' .env
sudo sed -i 's#^APP_URL=.*#APP_URL=https://yourdomain.com#' .env
sudo -u www-data php artisan config:cache
```

## 6. Create your admin account
No default credentials are seeded in production. Create one:
```bash
cd /opt/sentinel/frontend-laravel
sudo -u www-data php artisan tinker --execute="\$u=App\Models\User::create(['email'=>'you@example.com','password'=>'use-a-strong-password','name'=>'Admin']); \$u->forceFill(['role'=>'admin','is_super'=>true])->save();"
```

## Updating later
```bash
cd /opt/sentinel && sudo git pull
sudo bash deploy/oracle/setup.sh yourdomain.com   # re-runnable; re-installs deps, migrates, restarts
```

## Troubleshooting
```bash
sudo systemctl status sentinel-engine        # engine up?
sudo journalctl -u sentinel-engine -f        # engine logs
sudo tail -f /var/log/nginx/error.log        # web errors
curl -s 127.0.0.1:8000/api/health            # engine health (on the VM)
```
- **502 / scans fail:** the engine isn't running — `sudo systemctl restart sentinel-engine`.
- **Site unreachable:** re-check the VCN Security List (step 2a).
- **Write errors:** `sudo chown -R www-data:www-data /opt/sentinel/frontend-laravel/{storage,bootstrap/cache,database}`.

## Notes / limits
- **SQLite** is plenty for low/moderate traffic and keeps it free. If you outgrow it,
  install Postgres locally on the same VM and switch `DB_CONNECTION=pgsql`.
- The engine makes **outbound** HTTP/DNS calls (that's the scanning) — Oracle allows
  this. The SSRF guard still blocks internal/loopback targets.
- Keep the VM patched: `sudo apt update && sudo apt upgrade`.
