"""Prepare private deployment files without exposing secrets in build logs."""
import base64
import json
import os
import pathlib
import secrets
import subprocess
import sys
import urllib.parse
import urllib.request

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None

def main():
    data = json.loads(os.environ["PILOT_BUILD_INPUT"])
    url = data["subscription_url"]
    password = data["archive_password"]
    parsed = urllib.parse.urlsplit(url)
    assert parsed.scheme == "https" and parsed.hostname and not parsed.username
    assert len(password) >= 24 and password.isascii() and all(c.isalnum() or c in "-_" for c in password)
    print("::add-mask::" + url, flush=True)
    print("::add-mask::" + password, flush=True)
    opener = urllib.request.build_opener(NoRedirect())
    with opener.open(url, timeout=15) as response:
        raw = response.read(524289)
    assert 0 < len(raw) <= 524288
    profile = json.loads(raw)
    if isinstance(profile, list):
        assert len(profile) == 1
        profile = profile[0]
    assert isinstance(profile, dict) and all(k in profile for k in ("inbounds", "outbounds", "routing"))
    assets = pathlib.Path("V2rayNG/app/src/main/assets")
    (assets / "managed-profile.json").write_text(json.dumps(profile), encoding="utf-8")
    (assets / "managed-update-url.txt").write_text(url, encoding="utf-8")
    key = pathlib.Path(os.environ["RUNNER_TEMP"]) / "pilot.jks"
    if data.get("keystore_base64"):
        key_password = data["keystore_password"]
        assert len(key_password) >= 16 and key_password.isalnum() and key_password.isascii()
        key.write_bytes(base64.b64decode(data["keystore_base64"], validate=True))
    else:
        key_password = secrets.token_hex(24)
        subprocess.run(["keytool", "-genkeypair", "-keystore", str(key), "-storetype", "PKCS12",
                        "-storepass", key_password, "-keypass", key_password, "-alias", "pilot",
                        "-keyalg", "RSA", "-keysize", "3072", "-validity", "10000",
                        "-dname", "CN=Cloud VPN Pilot"], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    print("::add-mask::" + key_password, flush=True)
    with open(os.environ["GITHUB_ENV"], "a", encoding="utf-8") as env:
        env.write("PILOT_KEY_PASSWORD=" + key_password + "\n")
        env.write("PILOT_ARCHIVE_PASSWORD=" + password + "\n")
    print("Private deployment input prepared.")

if __name__ == "__main__":
    try:
        main()
    except Exception:
        print("Private provisioning failed: check secret, subscription response and signing inputs.", file=sys.stderr)
        sys.exit(1)
