#!/usr/bin/env python3
"""Exercise signed synthetic APK upgrades on a disposable Android emulator.

Only the runner-local Xray/HTTP fixture is used; no deployment key, VPS, or
release signing material is required. The separate probe has a different signer.
"""
import contextlib
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import uuid
import xml.etree.ElementTree as ET
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

BASE = Path(os.environ["RUNNER_TEMP"]) / "rouge-emulator"
APK_DIR = Path("rouge-built-apks")
PKG = "net.mariweb.vpn"
ACT = PKG + "/com.v2ray.ang.ui.main.MainActivity"
PROBE_PKG = "net.mariweb.vpn.ciprobe"
PROBE = PROBE_PKG + "/.Probe"
DEST = "rouge-ci.google.com"
RU_DEST = "rouge-ci.test.ru"
DEST_PORT = 18090
BODY = b"rouge-emulator-local-only"
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "rouge-individual/server"))
from personalize_android import ASSET, MARKER, CAPABLE, rewrite, cert

def run(args, data=None, timeout=90, check=True):
    result = subprocess.run([str(x) for x in args], input=data, capture_output=True, timeout=timeout)
    if check and result.returncode:
        # Only disposable CI inputs are used. Do not dump app MMKV or profile contents.
        raise RuntimeError(f"{Path(str(args[0])).name} exit={result.returncode}: "
                           + (result.stderr+result.stdout).decode(errors="replace")[-1200:])
    return (result.stdout + result.stderr).decode(errors="replace")

def adb(*args, timeout=90, check=True):
    return run(["adb", *args], timeout=timeout, check=check)

def report(stage, **fields):
    print(json.dumps({"stage": stage, **fields}), flush=True)

def assert_stage(name, condition):
    report(name, passed=bool(condition))
    if not condition:
        raise AssertionError(name)

LABELS = {
    "Подключить": ("Подключить", "Connect"),
    "Отключить": ("Отключить", "Disconnect"),
    "Настройки": ("Настройки", "Settings"),
    "Закрыть настройки": ("Закрыть настройки", "Close settings"),
    "Все сайты через VPN": ("Все сайты через VPN", "All sites via VPN"),
    "Зарубежные сайты через VPN": ("Зарубежные сайты через VPN", "Foreign sites via VPN"),
    "Светлая тема": ("Светлая тема", "Light theme"),
    "Тёмная тема": ("Тёмная тема", "Dark theme"),
    "Проверить подключение": ("Проверить подключение", "Check connection"),
}

TAGS = {
    "Подключить": "vpn_toggle", "Отключить": "vpn_toggle",
    "Настройки": "rouge_settings", "Закрыть настройки": "rouge_close",
    "Все сайты через VPN": "rouge_full", "Зарубежные сайты через VPN": "rouge_split",
    "Светлая тема": "rouge_light", "Тёмная тема": "rouge_dark",
    "Проверить подключение": "rouge_check",
}

def wait_ui(label, click=False, timeout=60, selected=False):
    deadline = time.monotonic() + timeout
    last_nodes = []
    names = LABELS.get(label, (label,))
    def normalized(value):
        return " ".join((value or "").split())
    while time.monotonic() < deadline:
        try:
            adb("shell", "uiautomator", "dump", "/sdcard/rouge-ci.xml", timeout=15)
            tree = ET.fromstring(adb("shell", "cat", "/sdcard/rouge-ci.xml"))
            nodes = list(tree.iter("node"))
            last_nodes = [{k: n.get(k) for k in ("resource-id", "text", "content-desc",
                           "enabled", "clickable", "selected", "checked")}
                          for n in nodes if n.get("package") == PKG and
                          (n.get("resource-id") or n.get("text") or n.get("content-desc"))]
            for node in nodes:
                if node.get("package") != PKG:
                    continue
                tag = node.get("resource-id", "").rsplit("/", 1)[-1]
                text_match = any(normalized(n.get(field)) in names
                                 for n in node.iter("node") for field in ("text", "content-desc"))
                # The toggle shares a test tag between connect and disconnect, so
                # always check the actual label when asserting its current state.
                if label in ("Подключить", "Отключить"):
                    if not text_match or (tag != TAGS[label] and node.get("clickable") != "true"):
                        continue
                elif tag != TAGS.get(label) and not (node.get("clickable") == "true" and text_match):
                    continue
                if selected and node.get("selected") != "true" and node.get("checked") != "true":
                    continue
                if click and (node.get("enabled") != "true" or node.get("clickable") != "true"):
                    continue
                if click:
                    x1, y1, x2, y2 = map(int, re.findall(r"\d+", node.attrib["bounds"]))
                    adb("shell", "input", "tap", str((x1+x2)//2), str((y1+y2)//2))
                    report("ui_action", label=label)
                elif selected:
                    report("ui_selected", label=label)
                return
        except (RuntimeError, subprocess.TimeoutExpired, ET.ParseError):
            pass
        time.sleep(1)
    # Synthetic test UI only; never dump the profile or MMKV.
    report("ui_missing", label=label, click=click, selected=selected, nodes=last_nodes[:35])
    raise RuntimeError(f"UI state missing: {label} (click={click}, selected={selected})")

def assert_rouge_footer(settings_open, version):
    expected = "rouge_version" if settings_open else "rouge_slogan"
    absent = "rouge_slogan" if settings_open else "rouge_version"
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        adb("shell", "uiautomator", "dump", "/sdcard/rouge-ci.xml", timeout=15)
        tree = ET.fromstring(adb("shell", "cat", "/sdcard/rouge-ci.xml"))
        nodes = {n.get("resource-id", "").rsplit("/", 1)[-1]: n for n in tree.iter("node")
                 if n.get("package") == PKG}
        if expected in nodes and absent not in nodes:
            label = nodes[expected].get("text", "")
            if settings_open:
                assert_stage("settings_plain_version", label.endswith(version) and "pilot" not in label.lower())
                anchor = nodes.get("rouge_check")
                chosen = nodes.get("rouge_dark")
                assert_stage("settings_actions_below_choices", anchor is not None and chosen is not None and
                             int(re.findall(r"\d+", anchor.get("bounds", ""))[1]) >=
                             int(re.findall(r"\d+", chosen.get("bounds", ""))[3]))
            else:
                assert_stage("home_slogan", label == "Freedom in One Touch")
                assert_stage("home_brand", nodes.get("rouge_brand") is not None
                             and nodes["rouge_brand"].get("text") == "Rouge VPN")
                anchor = nodes.get("vpn_toggle")
            assert_stage(expected + "_bottom", anchor is not None and
                         int(re.findall(r"\d+", nodes[expected].get("bounds", ""))[1]) >=
                         int(re.findall(r"\d+", anchor.get("bounds", ""))[3]))
            return
        time.sleep(1)
    raise AssertionError("incorrect footer visibility: " + expected)


def keystore(path, alias):
    run(["keytool", "-genkeypair", "-keystore", path, "-storepass", "android",
         "-keypass", "android", "-alias", alias, "-keyalg", "RSA", "-keysize", "2048",
         "-validity", "2", "-dname", "CN=Disposable CI, O=Rouge Test, C=DE"])

def sign(raw, target, key, alias):
    aligned = target.with_suffix(".aligned.apk")
    run(["zipalign", "-P", "16", "-f", "4", raw, aligned])
    run(["apksigner", "sign", "--ks", key, "--ks-key-alias", alias,
         "--ks-pass", "pass:android", "--key-pass", "pass:android", "--out", target, aligned])
    run(["zipalign", "-c", "-P", "16", "4", target])
    run(["apksigner", "verify", target])
    aligned.unlink()

def make_shared(base, target, profile, key):
    raw = target.with_suffix(".raw.apk")
    with zipfile.ZipFile(base) as src, zipfile.ZipFile(raw, "w") as dst:
        names = set(src.namelist())
        assert CAPABLE in names and ASSET not in names and MARKER not in names
        for item in src.infolist():
            if re.fullmatch(r"META-INF/(MANIFEST\.MF|[^/]+\.(SF|RSA|DSA|EC))", item.filename, re.I):
                continue
            dst.writestr(item, src.read(item))
        dst.writestr(ASSET, json.dumps(profile, separators=(",", ":")))
    sign(raw, target, key, "ci")
    raw.unlink()

def build_probe():
    """A second, differently signed UID, not instrumentation inside the VPN app."""
    key = BASE / "probe.jks"
    keystore(key, "probe")
    work = BASE / "probe"
    work.mkdir()
    manifest = work / "AndroidManifest.xml"
    manifest.write_text(f"""<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="{PROBE_PKG}">
      <uses-permission android:name="android.permission.ACCESS_NETWORK_STATE"/>
      <uses-permission android:name="android.permission.INTERNET"/>
      <queries><package android:name="{PKG}"/></queries>
      <application android:label="Disposable probe" android:allowBackup="false"/>
      <instrumentation android:name=".Probe" android:targetPackage="{PROBE_PKG}" android:functionalTest="true"/>
    </manifest>""")
    source = work / "Probe.java"
    source.write_text(f"""package {PROBE_PKG};
import android.app.*;
import android.content.*;
import android.os.*;
import android.net.*;
public class Probe extends Instrumentation {{
    private Bundle args;
    public void onCreate(Bundle arguments) {{ args=arguments; start(); }}
    public void onStart() {{
        Context context=getTargetContext();
        String mode=args.getString("mode","status");
        Intent i=null;
        if ("stop".equals(mode)) i=new Intent("{PKG}.action.service").setPackage("{PKG}").putExtra("key",4);
        if ("fake".equals(mode)) i=new Intent("{PKG}.action.activity").setPackage("{PKG}").putExtra("key",41);
        if ("widget".equals(mode)) i=new Intent("{PKG}.action.widget.click")
             .setClassName("{PKG}","com.v2ray.ang.receiver.WidgetProvider");
        if (i!=null) {{
            try {{ context.sendBroadcast(i); }} catch(SecurityException denied) {{ }}
            SystemClock.sleep(1200);
        }}
        ConnectivityManager manager=(ConnectivityManager)context.getSystemService(Context.CONNECTIVITY_SERVICE);
        NetworkCapabilities capabilities=manager.getNetworkCapabilities(manager.getActiveNetwork());
        Bundle result=new Bundle();
        result.putString("vpn",Boolean.toString(capabilities!=null && capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN)));
        finish(Activity.RESULT_OK,result);
    }}
}}""")
    jar = Path(os.environ["ANDROID_HOME"]) / "platforms/android-37.0/android.jar"
    classes, dex = work / "classes", work / "dex"
    classes.mkdir(); dex.mkdir()
    unsigned = work / "unsigned.apk"
    run(["aapt2", "link", "-I", jar, "--manifest", manifest, "--min-sdk-version", "24",
         "--target-sdk-version", "34", "--version-code", "1", "--version-name", "1", "-o", unsigned])
    run(["javac", "-source", "8", "-target", "8", "-classpath", jar, "-d", classes, source])
    run(["d8", "--min-api", "24", "--lib", jar, "--output", dex, *classes.rglob("*.class")])
    with zipfile.ZipFile(unsigned, "a") as z:
        z.write(dex / "classes.dex", "classes.dex", compress_type=zipfile.ZIP_DEFLATED)
    target = BASE / "probe.apk"
    sign(unsigned, target, key, "probe")
    assert_stage("independent_probe_signer", cert(target) != cert(BASE / "shared.apk"))
    return target

class Echo(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Length", str(len(BODY)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(BODY)
    def log_message(self, *_):
        pass

class Fixture:
    def __init__(self):
        self.shared, self.personal = str(uuid.uuid4()), str(uuid.uuid4())
        self.cert, self.key = BASE/"cert.pem", BASE/"key.pem"
        run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
             "-subj", "/CN=pilot.invalid", "-addext", "subjectAltName=DNS:pilot.invalid",
             "-keyout", self.key, "-out", self.cert])
        der = subprocess.check_output(["openssl", "x509", "-in", str(self.cert), "-outform", "DER"])
        self.pin = hashlib.sha256(der).hexdigest()
        self.echo = ThreadingHTTPServer(("127.0.0.1", 0), Echo)
        threading.Thread(target=self.echo.serve_forever, daemon=True).start()
        self.port = 18443
        self.proc = None
        self.access = BASE/"access.log"
        self.log = BASE/"server.log"
    def profile(self, identity):
        return {"inbounds":[{"tag":"socks","listen":"127.0.0.1","port":10808,"protocol":"socks",
                             "settings":{"auth":"noauth","udp":True}}],
                "outbounds":[{"tag":"proxy","protocol":"vless",
                              "settings":{"vnext":[{"address":"10.0.2.2","port":self.port,
                                                   "users":[{"id":identity,"encryption":"none"}]}]},
                              "streamSettings":{"network":"xhttp","security":"tls",
                                                "xhttpSettings":{"path":"/pilot","mode":"packet-up"},
                                                "tlsSettings":{"serverName":"pilot.invalid",
                                                               "pinnedPeerCertSha256":self.pin,"alpn":["h2"]}}}],
                "routing":{"domainStrategy":"AsIs","rules":[]}}
    def start(self, revoked=False):
        self.stop()
        clients = [{"id":self.shared,"email":"legacy-fixture"}]
        if not revoked:
            clients.append({"id":self.personal,"email":"personal-fixture"})
        # The only allowed outbound target is our runner-local HTTP fixture.
        # All other requests (including automatic public health checks) are blocked.
        config = {"log":{"loglevel":"warning","access":str(self.access)},
                  "inbounds":[{"tag":"fixture-vless","listen":"127.0.0.1","port":self.port,"protocol":"vless",
                               "settings":{"clients":clients,"decryption":"none"},
                               "streamSettings":{"network":"xhttp","security":"tls",
                                                 "xhttpSettings":{"path":"/pilot","mode":"auto"},
                                                 "tlsSettings":{"certificates":[{"certificateFile":str(self.cert),
                                                                                  "keyFile":str(self.key)}]}}}],
                  "outbounds":[{"tag":"block","protocol":"blackhole"},
                               {"tag":"echo","protocol":"freedom","settings":{
                                   "redirect":f"127.0.0.1:{self.echo.server_port}",
                                   "finalRules":[{"action":"allow","network":"tcp","ip":["127.0.0.1/32"],
                                                  "port":str(self.echo.server_port)},
                                                 {"action":"block","network":"tcp,udp"}]}}],
                  "routing":{"rules":[{"type":"field","inboundTag":["fixture-vless"],"domain":["full:"+DEST,"full:"+RU_DEST],
                                       "port":str(DEST_PORT),"outboundTag":"echo"}]}}
        path=BASE/"server.json"
        path.write_text(json.dumps(config))
        binary=BASE/"xray"
        run([binary,"run","-test","-config",path])
        with self.log.open("ab") as output:
            self.proc=subprocess.Popen([str(binary),"run","-config",str(path)],stdout=output,stderr=subprocess.STDOUT)
        for _ in range(100):
            if self.proc.poll() is not None:
                raise RuntimeError("Local Xray fixture exited")
            try:
                with socket.create_connection(("127.0.0.1",self.port),timeout=.2): return
            except OSError: time.sleep(.1)
        raise RuntimeError("Local Xray fixture did not start")
    def stop(self):
        if self.proc:
            self.proc.terminate()
            try: self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill();self.proc.wait(timeout=5)
            self.proc=None
    def close(self):
        self.stop()
        self.echo.shutdown()
        self.echo.server_close()

def probe(mode="status"):
    result = adb("shell", "am", "instrument", "-w", "-e", "mode", mode, PROBE)
    match = re.search(r"INSTRUMENTATION_RESULT: vpn=(true|false)", result)
    if not match:
        raise RuntimeError("Independent probe did not report VPN state: "+result[-600:])
    return match.group(1) == "true"

def install(apk, fresh=False):
    if fresh: adb("uninstall", PKG, check=False)
    adb("install", "-r", "-g", str(apk), timeout=180)
    adb("shell", "appops", "set", PKG, "ACTIVATE_VPN", "allow")
    adb("shell", "am", "start", "-W", "-n", ACT)
    wait_ui("Подключить")

def connect_vpn():
    wait_ui("Подключить", click=True)
    wait_ui("Отключить", timeout=90)
    for _ in range(10):
        if probe(): return
        time.sleep(1)
    raise AssertionError("Independent app did not see Android VPN transport")

def disconnect_vpn():
    wait_ui("Отключить", click=True)
    wait_ui("Подключить", timeout=75)
    for _ in range(10):
        if not probe():
            # No am start/relaunch: the original foreground UI must still
            # offer Connect once independent VPN transport has disappeared.
            wait_ui("Подключить", timeout=15)
            assert_stage("disconnect_keeps_ui_open", True)
            return
        time.sleep(1)
    raise AssertionError("VPN transport remains after disconnect")

def read_exact(conn, count):
    data=bytearray()
    while len(data)<count:
        chunk=conn.recv(count-len(data))
        if not chunk: raise EOFError("SOCKS connection closed")
        data.extend(chunk)
    return bytes(data)

@contextlib.contextmanager
def forwarded_socks():
    value = adb("forward", "tcp:0", "tcp:10808").strip()
    match = re.search(r"(?m)^(\d+)$",value)
    if not match: raise RuntimeError("ADB did not allocate forwarding port")
    port=match.group(1)
    try: yield int(port)
    finally: adb("forward","--remove","tcp:"+port,check=False)

def echo_request(destination=DEST):
    try:
        with forwarded_socks() as port:
            with socket.create_connection(("127.0.0.1",port),timeout=7) as conn:
                conn.sendall(bytes.fromhex("050100"))
                if read_exact(conn,2)!=bytes.fromhex("0500"):return False
                host=destination.encode()
                conn.sendall(bytes.fromhex("05010003")+bytes([len(host)])+host+struct.pack("!H",DEST_PORT))
                response=read_exact(conn,4)
                if response[:2]!=bytes.fromhex("0500"):return False
                size={1:4,4:16}.get(response[3])
                if response[3]==3:size=read_exact(conn,1)[0]
                if size is None:return False
                read_exact(conn,size+2)
                conn.sendall((f"GET /check HTTP/1.1\r\nHost: {destination}:{DEST_PORT}\r\nConnection: close\r\n\r\n").encode())
                reply=http.client.HTTPResponse(conn)
                reply.begin()
                try:return reply.status==200 and reply.read()==BODY
                finally:reply.close()
    except (OSError, EOFError, http.client.HTTPException):
        return False

def access_since(fixture, offset):
    if not fixture.access.exists():return ""
    with fixture.access.open("rb") as f:
        f.seek(offset)
        return f.read().decode(errors="replace")

def verify_identity(fixture, stage, expected, destination=DEST):
    offset=fixture.access.stat().st_size if fixture.access.exists() else 0
    received=False
    for _ in range(5):
        if echo_request(destination):
            received=True;break
        time.sleep(1)
    assert_stage(stage+"_echo_through_vless",received)
    identity=False
    for _ in range(10):
        lines=access_since(fixture,offset).splitlines()
        identity=any(destination in line and expected in line for line in lines)
        if identity:break
        time.sleep(.5)
    assert_stage(stage+"_authenticated_identity",identity)

def main():
    report("android_ready", sdk=adb("shell","getprop","ro.build.version.sdk").strip())
    apks=[p for p in APK_DIR.rglob("*.apk") if "x86_64" in p.name]
    if len(apks)!=1: raise RuntimeError("Expected one x86_64 debug APK")
    badging = run(["aapt2", "dump", "badging", apks[0]])
    version = re.search(r"versionName='([^']+)'", badging).group(1)
    fixture=Fixture()
    key=BASE/"ci.jks"
    try:
        keystore(key,"ci")
        make_shared(apks[0],BASE/"shared.apk",fixture.profile(fixture.shared),key)
        make_shared(apks[0],BASE/"unmarked-update.apk",fixture.profile(fixture.personal),key)
        rewrite(BASE/"shared.apk",BASE/"personal.raw.apk",fixture.personal)
        sign(BASE/"personal.raw.apk",BASE/"personal.apk",key,"ci")
        assert_stage("same_signer_upgrade",cert(BASE/"shared.apk")==cert(BASE/"personal.apk"))
        with zipfile.ZipFile(BASE/"personal.apk") as z:
            assert_stage("signed_personal_marker",z.read(MARKER)==b"1\n")
        probe_apk=build_probe()
        adb("install","-r","-g",str(probe_apk),timeout=180)
        fixture.start()
        install(BASE/"shared.apk",fresh=True)
        assert_stage("no_vpn_before_connect",not probe())
        assert_rouge_footer(False, version)
        connect_vpn()
        verify_identity(fixture,"shared_install","legacy-fixture")
        disconnect_vpn()
        assert_stage("shared_disconnect",not probe())
        # UI selections are persisted, not just visually swapped. The full mode must
        # route a synthetic Russian domain through the same shared VLESS identity.
        wait_ui("Настройки", click=True)
        assert_rouge_footer(True, version)
        wait_ui("Все сайты через VPN", click=True)
        wait_ui("Все сайты через VPN", selected=True)
        wait_ui("Тёмная тема", click=True)
        wait_ui("Тёмная тема", selected=True)
        wait_ui("Закрыть настройки", click=True)
        assert_rouge_footer(False, version)
        adb("shell", "am", "force-stop", PKG)
        adb("shell", "am", "start", "-W", "-n", ACT)
        wait_ui("Подключить")
        wait_ui("Настройки", click=True)
        wait_ui("Все сайты через VPN", selected=True)
        wait_ui("Тёмная тема", selected=True)
        assert_stage("mode_and_theme_persist_after_restart", True)
        wait_ui("Закрыть настройки", click=True)
        connect_vpn()
        verify_identity(fixture, "full_mode_russian_site", "legacy-fixture", RU_DEST)
        disconnect_vpn()
        wait_ui("Настройки", click=True)
        wait_ui("Зарубежные сайты через VPN", click=True)
        wait_ui("Зарубежные сайты через VPN", selected=True)
        wait_ui("Светлая тема", click=True)
        wait_ui("Светлая тема", selected=True)
        wait_ui("Закрыть настройки", click=True)
        assert_stage("split_and_light_restored", True)
        # No clear/uninstall: an unmarked update must not silently change the cached key.
        install(BASE/"unmarked-update.apk")
        connect_vpn()
        verify_identity(fixture,"unmarked_upgrade_preserves_shared","legacy-fixture")
        disconnect_vpn()
        # Explicitly signed marked APK, same package/signer, keeps installed app data.
        install(BASE/"personal.apk")
        connect_vpn()
        verify_identity(fixture,"personal_upgrade_migrates_uuid","personal-fixture")
        for mode in ("stop","fake","widget"):
            assert_stage("external_"+mode+"_cannot_control_vpn",probe(mode))
            wait_ui("Отключить")
            verify_identity(fixture,"after_external_"+mode,"personal-fixture")
        disconnect_vpn()
        connect_vpn()
        verify_identity(fixture,"personal_reconnect","personal-fixture")
        disconnect_vpn()
        install(BASE/"personal.apk",fresh=True)
        connect_vpn()
        verify_identity(fixture,"personal_fresh_install","personal-fixture")
        disconnect_vpn()
        fixture.start(revoked=True)
        connect_vpn()
        offset=fixture.access.stat().st_size if fixture.access.exists() else 0
        assert_stage("revoked_personal_cannot_fetch_echo",not echo_request())
        assert_stage("revoked_personal_no_shared_fallback","legacy-fixture" not in access_since(fixture,offset))
        disconnect_vpn()
        install(BASE/"shared.apk",fresh=True)
        connect_vpn()
        verify_identity(fixture,"shared_after_personal_revocation","legacy-fixture")
        disconnect_vpn()
        assert_stage("final_disconnect",not probe())
    finally:
        adb("shell","am","force-stop",PKG,check=False)
        adb("uninstall",PKG,check=False)
        adb("uninstall",PROBE_PKG,check=False)
        fixture.close()

if __name__=="__main__":
    try:
        main()
    except Exception as error:
        report("failure",passed=False,error=type(error).__name__,reason=str(error)[:1000])
        # Synthetic process logs only; never print the cached configuration or credentials.
        for log in (BASE/"server.log",BASE/"access.log"):
            if log.exists(): print(log.name+": "+log.read_text(errors="replace")[-2500:])
        try:
            # Only selected known lifecycle messages, not arbitrary logcat/profile data.
            lines=adb("logcat","-d","-s","ManagedVPN",timeout=10,check=False)
            print("\n".join(line for line in lines.splitlines() if re.search(r"CONFIG_BOOTSTRAP_(OK|FAILED)|CONFIG_REFRESH_FAILED_CACHE_RETAINED|PERSONAL_PROFILE_CHECK_FAILED|HEALTH_(OK|FAILED)",line))[-2500:])
        except Exception: pass
        raise SystemExit(1)
