#!/bin/bash
set -euo pipefail
[[ $EUID == 0 ]] || { echo "Run as root"; exit 1; }
cd "$(dirname "$0")"
python3 -m unittest discover -v
getent group rouge-registry >/dev/null || groupadd --system rouge-registry
id rouge-registry >/dev/null 2>&1 || useradd --system --gid rouge-registry --home-dir /var/lib/rouge-registry --shell /usr/sbin/nologin rouge-registry
install -d -m 0755 /opt/rouge-registry
install -d -o rouge-registry -g rouge-registry -m 0700 /var/lib/rouge-registry
install -m 0644 registry.py activation.py gateway.py deploy.py xray_sync.py stats.py personalize_android.py /opt/rouge-registry/
runuser -u rouge-registry -- python3 /opt/rouge-registry/registry.py list
runuser -u rouge-registry -- touch /var/lib/rouge-registry/users.sqlite3.deploy.lock
chmod 0600 /var/lib/rouge-registry/users.sqlite3.deploy.lock
systemd-analyze verify systemd/rouge-gateway.service systemd/rouge-stats.service systemd/rouge-stats.timer
# nginx serves only published artifacts; private signing material stays elsewhere.
install -d -o root -g www-data -m 0750 /var/www/rouge-downloads
install -m 0644 systemd/*.service systemd/*.timer /etc/systemd/system/
systemctl daemon-reload
echo "Installed inactive units. Configure private artifacts, nginx and Xray before enabling."
