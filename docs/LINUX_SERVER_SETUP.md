# Linux Server Setup (Phase 36)

Target: one small Linux server (Debian/Ubuntu examples).

```bash
sudo apt update && sudo apt install -y nodejs   # need Node >= 22.5
node --version
sudo useradd --system --home /opt/safephone-bd safephone
sudo mkdir -p /opt/safephone-bd /var/lib/safephone-bd/backups /etc/safephone-bd
# copy the project to /opt/safephone-bd, then:
sudo chown -R safephone:safephone /opt/safephone-bd /var/lib/safephone-bd
```

Secrets file `/etc/safephone-bd/env` (mode 600, root-owned):

```
SAFEPHONE_BOOTSTRAP_TOKEN=<openssl rand -hex 32>
SAFEPHONE_BACKUP_KEY=<openssl rand -hex 32>
```

Install the systemd unit and start:

```bash
sudo cp deploy/systemd/safephone.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now safephone
curl http://127.0.0.1:8787/health
```

Firewall: allow SSH from your admin IP only, 80/443 for the
reverse proxy, and never expose 8787 publicly. See
INFRASTRUCTURE_SECURITY_CHECKLIST.md.
