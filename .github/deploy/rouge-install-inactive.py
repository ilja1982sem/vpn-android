#!/usr/bin/python3 -I
"""Pinned first installation; never edits/restarts the production VPN."""
import base64
import copy
import hashlib
import json
import os
import pathlib
import shutil
import signal
import subprocess
import sys
import tempfile
import uuid

EXPECTED_SHA256 = "50ee600434dc5823c72eb9fd8907285dadb093dff99d7d4e86dc92fefb382c37"
FILES = ["registry.py","activation.py","gateway.py","deploy.py","xray_sync.py","stats.py","personalize_android.py","install-services.sh","nginx-locations.conf","systemd/rouge-gateway.service","systemd/rouge-stats.service","systemd/rouge-stats.timer","test_activation.py","test_deploy.py","test_gateway.py","test_lifetime.py","test_personalize_android.py","test_registry.py","test_stats.py","test_xray_sync.py"]
XRAY = "/usr/local/bin/xray"
CONFIG = pathlib.Path("/usr/local/etc/xray/config.json")
UNITS = ("rouge-gateway.service", "rouge-stats.service", "rouge-stats.timer")
NEW_DIRS = tuple(map(pathlib.Path, ("/opt/rouge-registry",
    "/var/lib/rouge-registry", "/var/www/rouge-downloads")))
ENV = {"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
       "HOME": "/root", "LC_ALL": "C.UTF-8", "PYTHONNOUSERSITE": "1"}

def run(args, **kw):
    return subprocess.run(args, check=True, timeout=kw.pop("timeout", 30), env=ENV, **kw)

def read_bundle(root):
    signal.alarm(40)
    raw = sys.stdin.buffer.read(256 * 1024 + 1)
    signal.alarm(0)
    if len(raw) > 256 * 1024 or hashlib.sha256(raw).hexdigest() != EXPECTED_SHA256:
        raise ValueError("Bundle digest not approved")
    data = json.loads(raw)
    if set(data) != set(FILES):
        raise ValueError("Unexpected bundle files")
    for name in FILES:
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(base64.b64decode(data[name], validate=True))

def validate(conf, label):
    print("Validating:", label, flush=True)
    run([XRAY, "run", "-test", "-config", str(conf)],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

def offline_test(root):
    # Imports are from the immutable, digest-checked bundle, in a root-only directory.
    sys.path.insert(0, str(root))
    from deploy import inspect_process, service_state
    from xray_sync import ADOPT_TAG, candidate
    state = service_state()
    inspect_process(CONFIG, XRAY, state)
    original = CONFIG.read_bytes()
    config = json.loads(original)
    selected = [i for i in config["inbounds"]
                if i.get("protocol") == "vless" and str(i.get("port")) == "443"]
    if len(selected) != 1:
        raise RuntimeError("Expected exactly one VLESS listener on port 443")
    inbound = selected[0]
    tag = inbound.get("tag")
    adopt = tag is None or tag == ""
    if adopt:
        tag = ADOPT_TAG
        print("Untagged legacy listener: assigning a tag only to the offline candidate", flush=True)
    elif not isinstance(tag, str):
        raise RuntimeError("Unexpected VLESS tag type")
    clients = copy.deepcopy(inbound["settings"]["clients"])
    if not clients:
        raise RuntimeError("No existing clients")
    print("Live VLESS listener and existing clients verified:", len(clients), flush=True)
    rows = [{"id": n, "vpn_uuid": str(uuid.uuid4()), "revoked": None} for n in (1, 2)]
    added = candidate(config, rows, tag, adopt_untagged=adopt)
    rows[0]["revoked"] = "synthetic-revocation"
    revoked = candidate(added, rows, tag)
    def users(value):
        return next(i for i in value["inbounds"] if i.get("tag") == tag)["settings"]["clients"]
    if users(added)[:len(clients)] != clients or users(revoked)[:len(clients)] != clients:
        raise RuntimeError("Existing client preservation failed")
    if [v["id"] for v in users(added)[len(clients):]] != [r["vpn_uuid"] for r in rows]:
        raise RuntimeError("Personal candidate generation failed")
    if [v["id"] for v in users(revoked)[len(clients):]] != [rows[1]["vpn_uuid"]]:
        raise RuntimeError("Personal revocation candidate failed")
    validate(CONFIG, "unchanged live config (no restart)")
    for name, value in (("added", added), ("revoked", revoked)):
        path = root / (name + ".json")
        path.write_text(json.dumps(value))
        path.chmod(0o600)
        validate(path, "offline " + name)
        path.unlink()
    if CONFIG.read_bytes() != original or service_state() != state:
        raise RuntimeError("Live Xray changed concurrently; stop")
    run(["/usr/sbin/nginx", "-t"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    print("OFFLINE_CANDIDATE_PASS", flush=True)
    return state, original

def fresh_install(root, state, original):
    from deploy import service_state
    unit_dir = pathlib.Path("/etc/systemd/system")
    if any(p.exists() or p.is_symlink() for p in (*NEW_DIRS, *(unit_dir/u for u in UNITS))):
        raise RuntimeError("Existing Rouge installation detected; refusing to overwrite")
    if subprocess.run(["getent", "passwd", "rouge-registry"],
                      env=ENV, stdout=subprocess.DEVNULL).returncode == 0:
        raise RuntimeError("Existing registry account detected")
    if subprocess.run(["getent", "group", "rouge-registry"],
                      env=ENV, stdout=subprocess.DEVNULL).returncode == 0:
        raise RuntimeError("Existing registry group detected")
    # Take fresh root-only backups before installation. No existing registry is present.
    backup_root = pathlib.Path("/root/rouge-backups")
    backup_root.mkdir(mode=0o700, exist_ok=True)
    backup = pathlib.Path(tempfile.mkdtemp(prefix="prepare-", dir=backup_root))
    shutil.copy2(CONFIG, backup / "xray-config.json")
    shutil.copytree("/etc/nginx", backup / "nginx", symlinks=True)
    if (backup / "xray-config.json").read_bytes() != original:
        raise RuntimeError("Backup verification failed")
    print("Fresh configuration backup saved", flush=True)
    # Installer creates files/accounts/empty registry and reloads unit definitions.
    # It does NOT start or enable services, touch nginx configuration or restart Xray.
    run(["/bin/bash", str(root / "install-services.sh")], cwd=root, timeout=120)
    for unit in UNITS:
        state_text = subprocess.run(["systemctl", "is-active", unit],
            env=ENV, text=True, capture_output=True, timeout=10).stdout.strip()
        if state_text != "inactive":
            raise RuntimeError("New unit is unexpectedly not inactive: " + unit)
        enabled = subprocess.run(["systemctl", "is-enabled", unit], env=ENV,
            text=True, capture_output=True, timeout=10).stdout.strip()
        if enabled not in ("disabled", "static"):
            raise RuntimeError("Unexpected enabled unit: " + unit)
    if CONFIG.read_bytes() != original or service_state() != state:
        raise RuntimeError("Production Xray changed during preparation")
    run(["systemctl", "is-active", "--quiet", "nginx"])
    print("ROUGE_PREPARE_PASS", flush=True)

if __name__ == "__main__":
    try:
        if os.geteuid() != 0 or len(sys.argv) != 1:
            raise PermissionError("Requires the exact approved root command")
        os.umask(0o077)
        with tempfile.TemporaryDirectory(prefix="rouge-prepare-", dir="/root") as directory:
            root = pathlib.Path(directory)
            read_bundle(root)
            state, original = offline_test(root)
            fresh_install(root, state, original)
    except Exception as error:
        # Never emit production config or client credentials.
        print("Preparation stopped:", type(error).__name__, file=sys.stderr)
        if isinstance(error, RuntimeError):
            print(str(error), file=sys.stderr)
        sys.exit(1)
