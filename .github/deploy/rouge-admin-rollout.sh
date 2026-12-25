#!/bin/bash
# Called over the owner's authorized administrative SSH connection.
set -euo pipefail
umask 077
stage="${1:?missing verified source directory}"
[[ "$(id -u)" == 0 && -d "$stage" ]]
base=/var/lib/rouge-release
app=/opt/rouge-registry
controller=/usr/local/sbin/rouge-release-control
db=/var/lib/rouge-registry/users.sqlite3
test -f "$base/template.apk"
test -f "$base/windows.exe"
test -f "$base/windows-version.json"
test -f "$db"
systemctl is-active --quiet xray
systemctl is-active --quiet nginx
nginx -t >/dev/null 2>&1
/usr/local/bin/xray run -test -config /usr/local/etc/xray/config.json >/dev/null 2>&1
echo ROUGE_CURRENT_SERVICES_PASS

# Do not overwrite any unfamiliar running installation or existing users.
if [[ ! -f "$base/activated" ]]; then
    for service in rouge-gateway.service rouge-stats.timer; do
        if systemctl is-active --quiet "$service"; then
            echo "Unexpected personal service is already running" >&2
            exit 1
        fi
    done
    python3 - <<'PY'
import json, pathlib, sqlite3
base=pathlib.Path('/var/lib/rouge-release')
config=pathlib.Path('/usr/local/etc/xray/config.json')
old=config.read_bytes()
backups=pathlib.Path('/root/rouge-backups')
assert any(p.read_bytes()==old for p in backups.glob('pilot-*/xray.json')), 'Current config is not an exact legacy rollback'
with sqlite3.connect('file:/var/lib/rouge-registry/users.sqlite3?mode=ro', uri=True) as db:
    assert db.execute('select count(*) from users').fetchone()[0]==0, 'Initial registry not empty'
    for name in ('deployed','deployment_gate'):
        if db.execute('select 1 from sqlite_master where name=?',(name,)).fetchone():
            assert db.execute('select count(*) from '+name).fetchone()[0]==0, 'Stale deployment state'
assert not any(pathlib.Path('/var/www/rouge-downloads').iterdir()), 'Unexpected published files'
assert not pathlib.Path('/etc/nginx/rouge-individual-locations.conf').exists()
assert b'rouge-individual-locations.conf' not in pathlib.Path('/etc/nginx/conf.d/vpn-sub.conf').read_bytes()
v=json.loads((base/'windows-version.json').read_text())
assert v=={'versionCode':308,'versionName':'0.3.8'}, 'Unexpected staged Windows version'
print('ROUGE_LEGACY_ROLLBACK_AND_STAGED_INSTALLERS_PASS')
PY
fi

# Run the changed tests against the staged files, using the installed dependencies.
(cd "$stage"; PYTHONPATH="$app" /usr/bin/python3 -m unittest -v test_deploy test_release_control)
/usr/bin/python3 -m py_compile "$stage/deploy.py" "$stage/release_control.py"
backup="$(mktemp -d /root/rouge-backups/admin-repair.XXXXXX)"
cp -a "$app/deploy.py" "$backup/deploy.py"
cp -a "$controller" "$backup/release-control"
install -o root -g root -m 0644 "$stage/deploy.py" "$app/deploy.py.new"
mv "$app/deploy.py.new" "$app/deploy.py"
install -o root -g root -m 0755 "$stage/release_control.py" "$controller.new"
mv "$controller.new" "$controller"
echo ROUGE_SERVER_READINESS_FIX_INSTALLED

# The owner explicitly approved this rollout and granted administrative access.
# Preserve the signing identities and the two already-uploaded installer templates.
if [[ ! -f "$base/activated" ]]; then
    printf '%s\n' 'owner-authorized administrative deployment retry' > "$base/approve-pilot"
    chmod 0600 "$base/approve-pilot"
fi
log="$(mktemp /root/rouge-backups/admin-activation.XXXXXX.log)"
echo ROUGE_RESUMING_PILOT
if ! "$controller" activate 2>&1 | tee "$log" | awk '/^ROUGE_[A-Z_]+/ || /^Rouge release stopped: [A-Za-z]+ [A-Za-z0-9_.-]+ [0-9]+$/ {print; fflush()}'; then
    # Retain detailed logs privately. Publish only safe health information.
    printf 'ROUGE_ADMIN_ACTIVATION_FAILED\n'
    systemctl show xray --property=ActiveState,SubState,MainPID
    systemctl is-active --quiet nginx && echo ROUGE_NGINX_ACTIVE
    exit 1
fi
test -f "$base/activated"
test -s /root/rouge-pilot-links.txt
for service in xray nginx rouge-gateway.service rouge-stats.timer; do
    systemctl is-active --quiet "$service"
done
echo ROUGE_PILOT_LINKS_READY
