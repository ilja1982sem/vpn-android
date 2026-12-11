#!/usr/bin/env python3
"""Exercise the existing APK via real Android VpnService and a runner-local Xray fixture.
The fixture is not a Russian network test. It uses only ephemeral credentials.
"""
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import time
import uuid
import xml.etree.ElementTree as ET

PKG = "net.mariweb.vpn"
PROBE = "net.mariweb.vpnprobe/.Probe"
ACT = PKG + "/com.v2ray.ang.ui.main.MainActivity"
ROOT = Path(os.environ["RUNNER_TEMP"]) / "fixture"

def run(args, data=None, timeout=60):
    r = subprocess.run(args, input=data, capture_output=True, timeout=timeout)
    if r.returncode:
        raise RuntimeError(f"{Path(args[0]).name} exit={r.returncode}")
    return r.stdout.decode("utf-8", errors="replace")

def adb(*args, data=None, timeout=60):
    return run(["adb", *args], data, timeout)

def report(stage, **fields):
    row = {"stage": stage, **fields}
    print(json.dumps(row, ensure_ascii=False), flush=True)
    with open("android-device-results.jsonl", "a", encoding="utf-8") as f:
        f.write(json.dumps(row, ensure_ascii=False) + "\n")

def wait_ui(label, click=False, timeout=60):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        try:
            adb("shell", "uiautomator", "dump", "/sdcard/device-test.xml", timeout=15)
            tree = ET.fromstring(adb("shell", "cat", "/sdcard/device-test.xml"))
            for n in tree.iter("node"):
                if label in (n.get("text"), n.get("content-desc")):
                    if click:
                        x1,y1,x2,y2 = map(int,re.findall(r"\d+",n.attrib["bounds"]))
                        adb("shell","input","tap",str((x1+x2)//2),str((y1+y2)//2))
                    return
        except Exception:
            pass
        time.sleep(2)
    raise RuntimeError("UI state missing: " + label)

def probe():
    s = adb("shell", "am", "instrument", "-w", PROBE, timeout=120)
    m = re.search(r"probe_json_b64=([A-Za-z0-9+/=]+)", s)
    if not m:
        raise RuntimeError("Independent network probe failed to report")
    return json.loads(base64.b64decode(m.group(1)))

def assert_stage(name, condition, **fields):
    report(name, passed=bool(condition), **fields)
    if not condition:
        raise RuntimeError(name)

def fixture():
    xray = ROOT / "xray"
    cert, key = ROOT/"cert.pem", ROOT/"key.pem"
    run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1",
         "-subj","/CN=pilot.invalid","-addext","subjectAltName=DNS:pilot.invalid",
         "-keyout",str(key),"-out",str(cert)])
    der = subprocess.check_output(["openssl","x509","-in",str(cert),"-outform","DER"])
    pin = hashlib.sha256(der).hexdigest()
    uid = str(uuid.uuid4())
    stream = {"network":"xhttp","security":"tls","xhttpSettings":{"path":"/pilot","mode":"auto"},
              "tlsSettings":{"certificates":[{"certificateFile":str(cert),"keyFile":str(key)}]}}
    server = {"log":{"loglevel":"warning","access":str(ROOT/"access.log")},
              "inbounds":[{"tag":"fixture-vless","listen":"127.0.0.1","port":18443,"protocol":"vless",
                           "settings":{"clients":[{"id":uid,"email":"fixture"}],"decryption":"none"},"streamSettings":stream},
                          {"tag":"fixture-socks","listen":"127.0.0.1","port":11081,"protocol":"socks","settings":{"auth":"noauth"}}],
              "outbounds":[{"tag":"direct","protocol":"freedom"}]}
    path = ROOT/"server.json"
    path.write_text(json.dumps(server))
    run([str(xray),"run","-test","-config",str(path)])
    profile = {"inbounds":[{"tag":"socks","listen":"127.0.0.1","port":10808,"protocol":"socks","settings":{"auth":"noauth","udp":True}}],
               "outbounds":[{"tag":"proxy","protocol":"vless",
                             "settings":{"vnext":[{"address":"127.0.0.1","port":18443,"users":[{"id":uid,"encryption":"none"}]}]},
                             "streamSettings":{"network":"xhttp","security":"tls",
                                               "xhttpSettings":{"path":"/pilot","mode":"packet-up"},
                                               "tlsSettings":{"serverName":"pilot.invalid","pinnedPeerCertSha256":pin,"alpn":["h2"]}}}],
               "routing":{"domainStrategy":"AsIs","rules":[]}}
    payload = json.dumps({"profile":profile,"astro":{"host":"10.0.2.2","port":11081}}).encode()
    log = open(ROOT/"server.log","wb")
    proc = subprocess.Popen([str(xray),"run","-config",str(path)],stdout=log,stderr=subprocess.STDOUT)
    log.close()
    try:
        for i in range(20):
            if proc.poll() is not None:
                raise RuntimeError("Fixture Xray terminated")
            try:
                with socket.create_connection(("127.0.0.1",11081),timeout=1):
                    return proc,payload
            except OSError:
                time.sleep(1)
        raise RuntimeError("Fixture SOCKS listener unavailable")
    except Exception:
        proc.terminate()
        proc.wait(timeout=10)
        raise

def main():
    report("android_ready", sdk=adb("shell","getprop","ro.build.version.sdk").strip())
    apks = list(Path("pilot-apks").rglob("*.apk"))
    vpn = next(p for p in apks if "x86_64" in p.name)
    tester = next(p for p in apks if "vpnprobe" in p.name)
    for p in (vpn,tester):
        adb("install","-r","-g",str(p),timeout=180)
    report("apks_installed", passed=True)
    adb("shell","am","start","-W","-n",ACT)
    wait_ui("Подключить")
    assert_stage("one_button_ui",True)
    baseline = probe()
    assert_stage("vpn_off_baseline", baseline.get("vpn") is False, probe=baseline)
    # Approve only the disposable emulator's VPN package.
    adb("shell","appops","set",PKG,"ACTIVATE_VPN","allow")
    proc,payload=fixture()
    try:
        adb("shell","am","force-stop",PKG)
        adb("shell","-T",f"run-as {PKG} sh -c 'mkdir -p files; cat > files/astro-pilot.json'",data=payload)
        adb("shell","am","start","-W","-n",ACT)
        wait_ui("Подключить",click=True)
        wait_ui("Отключить",timeout=75)
        report("vpn_service_started",passed=True)
        through = probe()
        checks=through.get("checks",{})
        access=(ROOT/"access.log").read_text(errors="replace") if (ROOT/"access.log").exists() else ""
        assert_stage("vpn_transport_detected",through.get("vpn") is True,probe=through)
        assert_stage("fixture_received_vless_traffic","fixture" in access and "accepted" in access)
        assert_stage("https_through_tunnel",checks.get("neutral",{}).get("http")==200)
        assert_stage("system_dns_resolution",all(through.get("dns_resolution",{}).get(h) is True for h in ("www.google.com","www.youtube.com","web.telegram.org")))
        wait_ui("Отключить",click=True)
        wait_ui("Подключить")
        time.sleep(2)
        after=probe()
        assert_stage("vpn_disconnect",after.get("vpn") is False,probe=after)
        report("local_fixture_complete",passed=True,dns_leak_proven_absent=False)
    finally:
        adb("shell","am","force-stop",PKG)
        proc.terminate()
        proc.wait(timeout=10)
        adb("shell","pm","clear",PKG)
    if os.environ.get("LIVE_ASTRO","").lower()=="true":
        if not os.environ.get("ASTRO_TEST_INPUT"):
            report("live_astro",passed=False,reason="Missing repository secret ASTRO_TEST_INPUT")
            raise RuntimeError("Missing private inputs")
        private=json.loads(os.environ["ASTRO_TEST_INPUT"])
        for value in private.values():
            if isinstance(value,str):
                print("::add-mask::"+value.replace("%","%25").replace("\r","%0D").replace("\n","%0A"),flush=True)
        adb("shell","appops","set",PKG,"ACTIVATE_VPN","allow")
        subprocess.run(["python3","scripts/astro-android-test.py","--count","3","--max-attempts","12","--interval","30"],check=True)
    else:
        report("live_astro",passed=None,reason="Not requested; no real credentials used")

if __name__=="__main__":
    try:
        main()
    except Exception as e:
        report("failure",passed=False,error=type(e).__name__)
        raise SystemExit(1)
