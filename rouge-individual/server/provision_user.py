#!/usr/bin/python3 -I
"""Local administrator operation for normal personal account issuance.

No SSH gate, sudoers rule, HTTP admin route or Actions workflow is installed
by this module. The bearer URLs are written only to a root-private receipt.
"""
import base64
import fcntl
import hashlib
import importlib.machinery
import importlib.util
import json
import os
import pwd
import re
import subprocess
import sys
import tempfile
from contextlib import closing
from pathlib import Path


def validate_label(label):
    label = label.strip()
    if not 1 <= len(label) <= 120 or any(not c.isprintable() for c in label):
        raise ValueError('Invalid user label')
    return label


def sha256(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def live_clients(config, tag=None):
    inbounds = [i for i in config['inbounds'] if i.get('protocol') == 'vless'
                and str(i.get('port')) == '443' and (tag is None or i.get('tag') == tag)]
    if len(inbounds) != 1 or not inbounds[0].get('tag'):
        raise RuntimeError('Expected one previously deployed VLESS listener')
    inbound = inbounds[0]
    return inbound['tag'], inbound['settings']['clients']


def verify_release(rc, prior):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from personalize_android import cert, release_info

    signed = rc.BASE / 'signed-template.apk'
    info = release_info(signed)
    expected = rc.validate_android(rc.BASE / 'template.apk')
    fields = ('versionCode', 'versionName')
    if any(info[k] != expected[k] for k in fields):
        raise RuntimeError('Android template publication incomplete')
    if cert(signed) != json.loads((rc.BASE / 'activated').read_text())['androidCertificate']:
        raise RuntimeError('Unexpected Android signing identity')
    for user in prior:
        manifest = json.loads((rc.DOWNLOADS / f'android-{user["id"]}-latest.json').read_text())
        if any(manifest[k] != info[k] for k in fields):
            raise RuntimeError('Prior Android updates are not completely published')
    public = rc.public()
    release = json.loads((rc.DOWNLOADS / 'windows-updates' /
                          public['windowsChannel'] / 'latest.json').read_text())
    staged = json.loads((rc.BASE / 'windows-version.json').read_text())
    if any(release[k] != staged[k] for k in fields):
        raise RuntimeError('Windows release publication incomplete')
    installer = rc.DOWNLOADS / 'windows.exe'
    if release['size'] != installer.stat().st_size or release['sha256'] != sha256(installer):
        raise RuntimeError('Windows installer differs from signed manifest')
    message = ('RougeVPN-Individual-Windows-v1\n'
               f'{release["versionCode"]}\n{release["versionName"]}\n'
               f'{release["size"]}\n{release["sha256"]}\n').encode()
    Ed25519PublicKey.from_public_bytes(bytes.fromhex(public['windowsPublicKey'])).verify(
        base64.b64decode(release['signature'], validate=True), message)
    return signed, info['versionName'], release['versionName']


def db_ownership(rc):
    account = pwd.getpwnam('rouge-registry')
    for suffix in ('', '-wal', '-shm', '-journal', '.deploy.lock'):
        path = Path(str(rc.DB) + suffix)
        if path.is_file():
            os.chown(path, account.pw_uid, account.pw_gid)


def apply_registry(rc, tag):
    rc.run([sys.executable, rc.APP / 'deploy.py', '--db', rc.DB,
            '--config', rc.XRAY, '--tag', tag], timeout=240,
           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def provision(rc, label):
    """Call under the existing root release lock; return a private receipt path."""
    from activation import confirmed, schema
    from deploy import inspect_process, service_state
    from personalize_android import publish_release
    from registry import connect, create, now

    label = validate_label(label)
    if not (rc.BASE / 'activated').is_file():
        raise RuntimeError('Personal distribution is not active')
    with closing(connect(rc.DB)) as db:
        schema(db)
        prior = list(db.execute('SELECT * FROM users WHERE revoked IS NULL ORDER BY id'))
        if not prior or any(not confirmed(db, row) for row in prior):
            raise RuntimeError('Previous accounts are not confirmed')
        if any(row['label'] == label for row in prior):
            raise ValueError('An active account with that label already exists')

    signed, android_version, windows_version = verify_release(rc, prior)
    tag, previous = live_clients(json.loads(rc.XRAY.read_bytes()))
    legacy = [client for client in previous if not client.get('email', '').startswith('rouge-rv-')]
    if not legacy:
        raise RuntimeError('No legacy baseline')
    inspect_process(rc.XRAY, '/usr/local/bin/xray', service_state())
    rc.live_probe(legacy[0]['id'])

    receipt_dir = rc.BASE / 'issued'
    receipt_dir.mkdir(mode=0o700, exist_ok=True)
    if receipt_dir.is_symlink() or receipt_dir.stat().st_uid != os.geteuid() or receipt_dir.stat().st_mode & 0o077:
        raise PermissionError('Receipt directory is not private')
    identifier = None
    deployed = False
    published = []
    receipt = None
    try:
        with closing(connect(rc.DB)) as db:
            identifier, token = create(db, label)
            key = db.execute('SELECT vpn_uuid FROM users WHERE id=?', (identifier,)).fetchone()[0]
        db_ownership(rc)
        receipt = receipt_dir / f'RV{identifier:04d}.json'
        if receipt.exists():
            raise RuntimeError('Unexpected previous receipt')
        password = (rc.SIGN / 'android.pass').read_text().strip()
        os.environ['ROUGE_KS_PASS'] = password
        os.environ['ROUGE_KEY_PASS'] = password
        with tempfile.TemporaryDirectory(dir=rc.DOWNLOADS) as tmp:
            stage = Path(tmp)
            publish_release(signed, stage, identifier, key, rc.SIGN / 'android.p12', 'rouge-personal')
            rc.web_permissions(stage)
            files = list(stage.iterdir())
            if not files or any(not item.is_file() or (rc.DOWNLOADS / item.name).exists() for item in files):
                raise RuntimeError('Unexpected personal artifact')
            for item in files:
                target = rc.DOWNLOADS / item.name
                os.replace(item, target)
                published.append(target)
        os.environ.pop('ROUGE_KS_PASS', None)
        os.environ.pop('ROUGE_KEY_PASS', None)

        # The existing deploy transaction closes issuance, validates and restarts
        # Xray, verifies its running generation and preserves unmanaged clients.
        deployed = True
        apply_registry(rc, tag)
        db_ownership(rc)
        _, actual = live_clients(json.loads(rc.XRAY.read_bytes()), tag)
        if any(client not in actual for client in previous):
            raise RuntimeError('Existing client changed')
        with closing(connect(rc.DB)) as db:
            schema(db)
            rows = list(db.execute('SELECT * FROM users WHERE revoked IS NULL ORDER BY id'))
            if not any(row['id'] == identifier for row in rows) or any(not confirmed(db, row) for row in rows):
                raise RuntimeError('Registry confirmation incomplete')
        rc.live_probe(legacy[0]['id'])
        for row in prior:
            rc.live_probe(row['vpn_uuid'])
        rc.live_probe(key)
        rc.wait_for_download_health([(identifier, token, key)])
        data = {'id': f'RV{identifier:04d}', 'label': label,
                'androidVersion': android_version, 'windowsVersion': windows_version,
                'android': f'{rc.ORIGIN}/install/{token}/android',
                'windows': f'{rc.ORIGIN}/install/{token}/windows'}
        rc.write_private(receipt, json.dumps(data, ensure_ascii=False).encode())
        return receipt
    except BaseException:
        if identifier is not None:
            # Refuse downloads immediately; reapply the previous active users to
            # remove the failed credential and re-verify the live registry.
            with closing(connect(rc.DB)) as db, db:
                db.execute('UPDATE users SET revoked=? WHERE id=?', (now(), identifier))
            try:
                if deployed:
                    apply_registry(rc, tag)
                    rc.live_probe(legacy[0]['id'])
            finally:
                for item in published:
                    item.unlink(missing_ok=True)
        raise
    finally:
        os.environ.pop('ROUGE_KS_PASS', None)
        os.environ.pop('ROUGE_KEY_PASS', None)
        db_ownership(rc)


def main():
    if os.geteuid() != 0 or len(sys.argv) != 2:
        raise PermissionError('Local root administrator and one label required')
    os.umask(0o077)
    loader = importlib.machinery.SourceFileLoader('rouge_installed_release',
                                               '/usr/local/sbin/rouge-release-control')
    spec = importlib.util.spec_from_loader(loader.name, loader)
    rc = importlib.util.module_from_spec(spec)
    loader.exec_module(rc)
    os.environ.clear()
    os.environ.update(rc.ENV)
    if rc.BASE.is_symlink() or rc.BASE.stat().st_uid != 0 or rc.BASE.stat().st_mode & 0o077:
        raise PermissionError('Release directory is not private')
    with (rc.BASE / 'lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        receipt = provision(rc, sys.argv[1])
    print(f'Personal account created. Private receipt: {receipt}', flush=True)
    if sys.stdout.isatty():
        data = json.loads(receipt.read_text())
        print(f'{data["id"]} — {data["label"]}')
        print(f'Android {data["androidVersion"]}: {data["android"]}')
        print(f'Windows {data["windowsVersion"]}: {data["windows"]}')


if __name__ == '__main__':
    try:
        main()
    except Exception as error:
        # Never print exception details containing a token or credential.
        print('Personal account issuance stopped:', type(error).__name__, file=sys.stderr)
        sys.exit(1)
