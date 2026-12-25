#!/usr/bin/python3 -I
"""Root-owned forced SSH command. Only pinned, unprivileged loopback tests."""
import base64
import fcntl
import hashlib
import json
import os
import pwd
import signal
import socket
import subprocess
import sys
import tempfile
from pathlib import Path

DIGEST_V1 = "acaa08b47ccaf2b51710e67bb652b62c9ffa076c5fc59e5659046a6cf5fae706"
DIGEST_V2 = "cc5aae5446d38ef322aab519bddc7ecdc25320e12086978c4fe4e5ea82ba0e8d"
FILES = {"registry.py", "xray_sync.py", "test_registry.py",
         "test_xray_sync.py", "test_xray_local.py"}
ROOT = Path("/var/lib/rouge-stage")
XRAY = "/usr/local/bin/xray"

def stage(expected_digest):
    # Bound input and time. The exact reviewed bundle is authorized, not
    # a commit chosen by the remote caller. Never execute arbitrary uploads.
    signal.alarm(30)
    raw = sys.stdin.buffer.read(128 * 1024 + 1)
    signal.alarm(0)
    if len(raw) > 128 * 1024 or hashlib.sha256(raw).hexdigest() != expected_digest:
        raise ValueError("Bundle digest does not match approved staging code")
    data = json.loads(raw)
    if set(data) != FILES:
        raise ValueError("Unexpected staging file list")
    with (ROOT / "stage.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        # Production stats listener must not be used by the fixture.
        with socket.socket() as test:
            test.bind(("127.0.0.1", 10085))
        with tempfile.TemporaryDirectory(dir=ROOT, prefix="run-") as directory:
            for name in sorted(FILES):
                (Path(directory) / name).write_bytes(base64.b64decode(data[name], validate=True))
            env = {"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": directory,
                   "PYTHONNOUSERSITE": "1", "LC_ALL": "C.UTF-8",
                   "ROUGE_TEST_XRAY": XRAY}
            proc = subprocess.Popen(
                ["/usr/bin/python3", "-m", "unittest", "-v",
                 "test_registry", "test_xray_sync", "test_xray_local"],
                cwd=directory, env=env, start_new_session=True)
            try:
                status = proc.wait(timeout=100)
            except BaseException:
                # Also stop Xray children if the test process times out.
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                proc.wait()
                raise
            if status:
                raise RuntimeError("Staging tests failed")
    print("ROUGE_STAGE_PASS", flush=True)

def main():
    if pwd.getpwuid(os.geteuid()).pw_name != "rouge-deploy":
        raise PermissionError("Only the restricted deployment user can run this gate")
    command = os.environ.get("SSH_ORIGINAL_COMMAND", "")
    if command in ("id", "/usr/bin/id", "printf ROUGE_UNRESTRICTED_PREFLIGHT"):
        return subprocess.call(["/usr/bin/id"])
    if command == "rouge-stage-ready-v1":
        print("ROUGE_STAGE_READY")
        return 0
    if command in ("rouge-stage-v1", "rouge-stage-v2"):
        stage(DIGEST_V2 if command.endswith("v2") else DIGEST_V1)
        return 0
    if command == "rouge-prepare-ready-v2":
        helper = "/usr/local/sbin/rouge-install-inactive"
        if os.access(helper, os.X_OK) and subprocess.run(
                ["/usr/bin/sudo", "-n", "-l", helper],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0:
            print("ROUGE_PREPARE_READY")
            return 0
        return 1
    if command == "rouge-prepare-v2":
        # Only the root-owned, digest-pinned first-install helper may use sudo.
        return subprocess.call(["/usr/bin/sudo", "-n", "/usr/local/sbin/rouge-install-inactive"])
    release_commands = {
        "rouge-release-public-v1": "public",
        "rouge-release-android-v1": "android",
        "rouge-release-windows-v1": "windows",
        "rouge-release-activate-v1": "activate",
    }
    if command in release_commands:
        return subprocess.call(["/usr/bin/sudo", "-n", "/usr/local/sbin/rouge-release-control", release_commands[command]])
    print("Command not allowed", file=sys.stderr)
    return 1

if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as error:
        print("Staging gate failed:", type(error).__name__, file=sys.stderr)
        sys.exit(1)
