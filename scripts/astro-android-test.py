#!/usr/bin/env python3
"""Real Android VPN tests through rotating AstroProxy residential egress.
Run on the PC whose public IP is authorized by AstroProxy.
No subscription or rotation URL is stored in the repository or results.
"""
import argparse
import copy
import socket
import tempfile
import base64
import datetime
import getpass
import ipaddress
import json
import os
import pathlib
import re
import shutil
import subprocess
import time
import urllib.parse
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET

PKG = "net.mariweb.vpn"
ACT = PKG + "/com.v2ray.ang.ui.main.MainActivity"
PROBE = "net.mariweb.vpnprobe/.Probe"
HOST = "45.81.32.196"
PORT = 10073
CENTRAL_TARGETS = {
    "Moscow": re.compile(r"moscow|moskva|moskov", re.I),
    "Tula": re.compile(r"tula|tulsk", re.I),
    "Ryazan": re.compile(r"ryazan|riazan|rjazan", re.I),
    "Belgorod": re.compile(r"belgorod", re.I),
    "Bryansk": re.compile(r"bryansk|briansk", re.I),
    "Vladimir": re.compile(r"vladimir", re.I),
    "Voronezh": re.compile(r"voronezh", re.I),
    "Ivanovo": re.compile(r"ivanovo", re.I),
    "Kaluga": re.compile(r"kaluga", re.I),
    "Kostroma": re.compile(r"kostroma", re.I),
    "Kursk": re.compile(r"kursk", re.I),
    "Lipetsk": re.compile(r"lipetsk", re.I),
    "Oryol": re.compile(r"oryol|orel|orlov|orël", re.I),
    "Smolensk": re.compile(r"smolensk", re.I),
    "Tambov": re.compile(r"tambov", re.I),
    "Tver": re.compile(r"tver", re.I),
    "Yaroslavl": re.compile(r"yaroslavl|iaroslavl", re.I),
    "Nizhny Novgorod": re.compile(r"nizhny novgorod|nizhniy novgorod|nizhegorod", re.I),
    "Penza": re.compile(r"penza", re.I),
    "Mordovia": re.compile(r"mordov", re.I),
    "Chuvashia": re.compile(r"chuvash", re.I),
    "Mari El": re.compile(r"mariy.el|mari.el", re.I),
    "Saratov": re.compile(r"saratov", re.I),
    "Samara": re.compile(r"samara", re.I),
    "Kirov": re.compile(r"kirov", re.I),
}

def command(args, data=None, timeout=30):
    r = subprocess.run(args, input=data, capture_output=True, timeout=timeout)
    if r.returncode:
        raise RuntimeError("Command failed: " + pathlib.Path(args[0]).name)
    return r.stdout.decode("utf-8", errors="replace")

def https(url, max_bytes=524288, rotation_endpoint=None):
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args, **kwargs):
            return None
    parsed = urllib.parse.urlsplit(url)
    valid_rotation = (rotation_endpoint is not None and parsed.scheme == "http"
                      and parsed.hostname == "node-ru-7.astroproxy.com"
                      and parsed.port == rotation_endpoint and parsed.path == "/api/changeIP"
                      and bool(urllib.parse.parse_qs(parsed.query).get("apiToken")))
    if (parsed.scheme != "https" and not valid_rotation) or not parsed.hostname or parsed.username:
        raise ValueError("Unexpected URL scheme or rotation endpoint")
    with urllib.request.build_opener(NoRedirect()).open(url, timeout=15) as response:
        body = response.read(max_bytes + 1)
    if len(body) > max_bytes:
        raise ValueError("Response exceeds size limit")
    return body

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--count", type=int, default=3)
    p.add_argument("--interval", type=float, default=3, help="Delay between rotation verification polls")
    p.add_argument("--rotation-min", type=float, default=35, help="Minimum seconds between provider rotation requests")
    p.add_argument("--max-attempts", type=int, default=12)
    p.add_argument("--central-only", action="store_true", help="Central Federal District and neighboring central European regions")
    p.add_argument("--allow-same-region", action="store_true", help="Permit additional unique IPs in previously tested regions")
    p.add_argument("--host", default=HOST)
    p.add_argument("--port", type=int, default=PORT)
    p.add_argument("--expected-exit", default="217.160.191.176")
    p.add_argument("--operator", default=r"er.telecom|dom\.ru|ertelecom")
    p.add_argument("--adb", default=shutil.which("adb") or "adb")
    p.add_argument("--serial")
    p.add_argument("--vpn-apk")
    p.add_argument("--probe-apk")
    p.add_argument("--out", default="astro-results.jsonl")
    p.add_argument("--auth", action="store_true", help="Prompt for optional proxy login/password")
    p.add_argument("--probe-timeout-scale", type=int, choices=(1, 3), default=1,
                   help="Diagnostic phase timeout multiplier; requires probe APK v3 for scale 3")
    p.add_argument("--diagnostic-controls", action="store_true",
                   help="Collect additional direct HTTPS controls before and after each Android test; consumes extra proxy traffic")
    a = p.parse_args()
    if not 1 <= a.count <= 50 or a.max_attempts < a.count or a.interval < 3:
        p.error("count 1..50, interval >=3 seconds, max-attempts >=count")
    ipaddress.ip_address(a.expected_exit)
    if not re.fullmatch(r"[A-Za-z0-9.-]+", a.host) or not 1 <= a.port <= 65535:
        p.error("Invalid proxy endpoint")
    output = pathlib.Path(a.out)
    if output.exists():
        p.error("Results path already exists; choose a fresh --out")
    curl = shutil.which("curl.exe") or shutil.which("curl")
    if not curl:
        p.error("curl is required")
    adb = [a.adb] + (["-s", a.serial] if a.serial else [])
    def ad(*args, data=None, timeout=30):
        return command(adb + list(args), data, timeout)
    if a.vpn_apk:
        ad("install", "-r", "-g", a.vpn_apk, timeout=180)
    if a.probe_apk:
        ad("install", "-r", "-g", a.probe_apk, timeout=180)
    ad("shell", "run-as", PKG, "id")
    ad("shell", "pm", "path", "net.mariweb.vpnprobe")
    private = json.loads(os.environ["ASTRO_TEST_INPUT"]) if os.environ.get("ASTRO_TEST_INPUT") else {}
    if private:
        if not all(private.get(k) for k in ("subscription_url", "rotation_url", "proxy_user", "proxy_password")):
            raise ValueError("Incomplete private test input")
    subscription = private.get("subscription_url") or getpass.getpass("VPN subscription HTTPS URL: ")
    rotation = private.get("rotation_url") or getpass.getpass("AstroProxy IP change URL: ")
    astro = {"host": a.host, "port": a.port}
    auth = []
    if a.auth or private.get("proxy_user"):
        astro["user"] = private.get("proxy_user") or input("AstroProxy login: ")
        astro["password"] = private.get("proxy_password") or getpass.getpass("AstroProxy password: ")
        auth = ["--proxy-user", astro["user"] + ":" + astro["password"]]
    profile = json.loads(https(subscription))
    payload = json.dumps({"profile": profile, "astro": astro}).encode()
    if len(payload) > 524288:
        raise ValueError("Test profile too large")
    def geo():
        raw = command([curl, "--silent", "--show-error", "--fail", "--connect-timeout", "8",
                       "--max-time", "15", "--max-filesize", "16384", "--noproxy", "localhost",
                       "--socks5-hostname", f"{a.host}:{a.port}", *auth, "https://ipinfo.io/json"], timeout=20)
        result = json.loads(raw)
        ipaddress.ip_address(result["ip"])
        return {k: result.get(k) for k in ("ip", "country", "region", "city", "org")}
    def ui():
        ad("shell", "uiautomator", "dump", "/sdcard/astro-ui.xml")
        return ET.fromstring(ad("shell", "cat", "/sdcard/astro-ui.xml"))
    def tap_label(label):
        for node in ui().iter("node"):
            if node.get("text") == label or node.get("content-desc") == label:
                values = list(map(int, re.findall(r"\d+", node.get("bounds", ""))))
                if len(values) == 4:
                    x1,y1,x2,y2 = values
                    ad("shell", "input", "tap", str((x1+x2)//2), str((y1+y2)//2))
                    return True
        return False
    def stop():
        ad("shell", "am", "force-stop", PKG)
        time.sleep(2)
    def start():
        ad("shell", "am", "start", "-W", "-n", ACT)
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            if tap_label("Подключить"):
                break
            time.sleep(1)
        else:
            raise RuntimeError("Connect button unavailable")
        deadline = time.monotonic() + 45
        while time.monotonic() < deadline:
            try:
                texts = [n.get("text") for n in ui().iter("node")]
                if "Отключить" in texts:
                    return
            except Exception:
                pass
            time.sleep(2)
        raise RuntimeError("VPN did not start; approve Android VPN permission on first use")
    def probe():
        events = []
        error = None
        try:
            r = subprocess.run(adb+["shell","am","instrument","-w","-e","probe_timeout_scale",str(a.probe_timeout_scale),PROBE],capture_output=True,timeout=75*a.probe_timeout_scale)
            out = r.stdout.decode("utf-8",errors="replace")
            if r.returncode:
                error = "ADBExit"+str(r.returncode)
        except subprocess.TimeoutExpired as e:
            out = (e.stdout or b"").decode("utf-8",errors="replace")
            error = "InstrumentationDeadline"
        for value in re.findall(r"probe_event_b64=([A-Za-z0-9+/=]+)",out):
            try: events.append(json.loads(base64.b64decode(value)))
            except Exception: pass
        m = re.search(r"probe_json_b64=([A-Za-z0-9+/=]+)",out)
        if m:
            report = json.loads(base64.b64decode(m.group(1)))
        else:
            report = {"error":error or "MissingProbeResult"}
        report["events"] = events
        if a.probe_timeout_scale == 3 and report.get("timeout_scale") != 3:
            report["error"] = "ProbeTimeoutScaleNotApplied"
        return report
    def core_diagnostics():
        # Never publish raw Android logs: they may contain profile or authentication details.
        try:
            raw = ad("logcat","-d","-t","1200","-v","brief",timeout=10).lower()
            terms = ("config_bootstrap_failed","astro_test_profile_ready","health_failed",
                     "health_ok","failed to dial","connection reset","i/o timeout","deadline exceeded",
                     "certificate","tls handshake","failed to lookup","no such host",
                     "failed to process outbound","broken pipe","connection refused")
            return {term:raw.count(term) for term in terms}
        except Exception as e:
            return {"error":type(e).__name__}
    def curl_control(url, endpoint, credentials=False):
        fmt = r'\n%{http_code} %{time_namelookup} %{time_connect} %{time_appconnect} %{time_starttransfer} %{time_total}'
        args = [curl,"--silent","--show-error","--connect-timeout",str(8*a.probe_timeout_scale),"--max-time",str(15*a.probe_timeout_scale),
                "--max-filesize","8192","--noproxy","localhost","--socks5-hostname",endpoint,
                *(auth if credentials else []),"--write-out",fmt,url]
        if endpoint.startswith("127.0.0.1:"):
            args[args.index("localhost")]="never.invalid"
        try:
            started=datetime.datetime.now(datetime.timezone.utc).isoformat()
            r=subprocess.run(args,capture_output=True,timeout=20*a.probe_timeout_scale)
            body,_,tail=r.stdout.decode("utf-8",errors="replace").rpartition("\n")
            row={"curl_exit":r.returncode,"started_utc":started,
                 "timeout_scale":a.probe_timeout_scale,"timings_are_cumulative":True}
            fields=tail.split()
            if len(fields)==6:
                row["http"]=int(fields[0])
                for name,value in zip(("dns","tcp","tls","first_byte","total"),fields[1:]):
                    row[name+"_ms"]=round(float(value)*1000)
            for line in body.splitlines():
                if line.startswith("ip="):
                    try: row["ip"]=str(ipaddress.ip_address(line[3:].strip()))
                    except ValueError: pass
            return row
        except Exception as e:
            return {"error":type(e).__name__}
    def linux_control():
        result={"relay_https_via_astro":curl_control("https://mari-web.net/relay-check",f"{a.host}:{a.port}",True)}
        binary=os.environ.get("XRAY_CONTROL_BIN")
        if not binary:
            result["linux_xray"]={"error":"ControlBinaryUnavailable"}
            return result
        with tempfile.TemporaryDirectory(prefix="vpn-control-") as directory:
            root=pathlib.Path(directory)
            cfg=copy.deepcopy(profile[0] if isinstance(profile,list) else profile)
            proxy=next(x for x in cfg["outbounds"] if x.get("protocol")=="vless")
            proxy["tag"]="proxy"
            proxy["streamSettings"].setdefault("sockopt",{})["dialerProxy"]="astro-test"
            server={"address":a.host,"port":a.port}
            if astro.get("user"):
                server["users"]=[{"user":astro["user"],"pass":astro["password"]}]
            cfg["outbounds"]=[proxy,{"tag":"astro-test","protocol":"socks","settings":{"servers":[server]}}]
            with socket.socket() as sock:
                sock.bind(("127.0.0.1",0))
                port=sock.getsockname()[1]
            cfg["inbounds"]=[{"tag":"socks","listen":"127.0.0.1","port":port,"protocol":"socks","settings":{"auth":"noauth","udp":True}}]
            cfg["routing"]={"domainStrategy":"AsIs","rules":[{"type":"field","network":"tcp,udp","outboundTag":"proxy"}]}
            cfg["dns"]={"servers":["https://1.1.1.1/dns-query","https://1.0.0.1/dns-query","https://8.8.8.8/dns-query"],"queryStrategy":"UseIP"}
            cfg.pop("fakedns",None)
            cfg["log"]={"loglevel":"warning"}
            path=root/"config.json"
            path.write_text(json.dumps(cfg)); path.chmod(0o600)
            test=subprocess.run([binary,"run","-test","-config",str(path)],capture_output=True,timeout=15)
            if test.returncode:
                result["linux_xray"]={"error":"ConfigRejected","exit":test.returncode}
                return result
            with open(root/"core.log","wb") as log:
                proc=subprocess.Popen([binary,"run","-config",str(path)],stdout=log,stderr=subprocess.STDOUT)
                try:
                    time.sleep(2)
                    if proc.poll() is not None:
                        result["linux_xray"]={"error":"CoreExited"}
                    else:
                        result["linux_xray"]={
                            "exit":curl_control("https://1.1.1.1/cdn-cgi/trace",f"127.0.0.1:{port}"),
                            "google":curl_control("https://www.google.com/generate_204",f"127.0.0.1:{port}")
                        }
                finally:
                    if proc.poll() is None:
                        proc.terminate()
                        try:proc.wait(timeout=5)
                        except subprocess.TimeoutExpired:proc.kill();proc.wait()
            logs=(root/"core.log").read_text(errors="replace").lower()
            result["linux_core_log_counts"]={term:logs.count(term) for term in ("timeout","deadline exceeded","certificate","tls","connection reset","failed to dial","no such host")}
        return result
    def assess(report):
        checks = report.get("checks", {})
        return (not report.get("error") and report.get("vpn") is True
                and checks.get("exit", {}).get("ip") == a.expected_exit
                and all(report.get("dns_resolution", {}).get(h) is True for h in
                        ("www.google.com", "www.youtube.com", "web.telegram.org"))
                and checks.get("google", {}).get("http") == 204
                and all(checks.get(h, {}).get("http") == 200 for h in ("youtube", "telegram", "neutral")))
    def record(row):
        with output.open("a", encoding="utf-8") as f:
            f.write(json.dumps(row, ensure_ascii=False) + "\n")
        print(json.dumps(row, ensure_ascii=False), flush=True)
    seen = set()
    cities = set()
    regions = set()
    passed = failed = uncertain = 0
    last = None
    stop()
    ad("shell", "-T", f"run-as {PKG} sh -c 'mkdir -p files; cat > files/astro-pilot.json'", data=payload)
    last_rotation_request = None
    try:
        for attempt in range(1, a.max_attempts+1):
            if len(seen) >= a.count:
                break
            # Close existing tunnel before rotating the residential endpoint.
            stop()
            try:
                if attempt > 1:
                    if last_rotation_request is not None:
                        remaining = a.rotation_min - (time.monotonic() - last_rotation_request)
                        if remaining > 0:
                            time.sleep(remaining)
                    last_rotation_request = time.monotonic()
                    https(rotation, 16384, rotation_endpoint=a.port)
                    time.sleep(a.interval)
                before = geo()
                if attempt > 1:
                    # Wait only while the provider still returns the previous IP.
                    for poll in range(4):
                        if before['ip'] != last:
                            break
                        time.sleep(a.interval)
                        before = geo()
            except urllib.error.HTTPError as e:
                retry_header = e.headers.get('Retry-After', '') if e.headers else ''
                delay = min(120, max(a.interval, int(retry_header))) if retry_header.isdigit() else 35
                record({'attempt': attempt, 'status': 'ROTATION_HTTP_ERROR', 'http_status': e.code, 'retry_after_s': delay})
                e.close()
                if e.code in (401, 403, 404):
                    break
                time.sleep(delay)
                continue
            except Exception as e:
                record({'attempt': attempt, 'status': 'ROTATION_OR_GEO_FAILED', 'error': type(e).__name__})
                time.sleep(max(a.interval, 15))
                continue
            ip = before["ip"]
            if ip == last or ip in seen:
                record({"attempt": attempt, "status": "DUPLICATE", **before})
                continue
            last = ip
            if (before["country"] != "RU" or not before["city"] or not before["region"]
                    or not re.search(a.operator, before.get("org") or "", re.I)):
                record({"attempt": attempt, "status": "WRONG_OR_UNVERIFIED_LOCATION", **before})
                continue
            target_region = next((name for name, pattern in CENTRAL_TARGETS.items() if pattern.search(before["region"])), None) if a.central_only else before["region"]
            if target_region is None:
                record({"attempt": attempt, "status": "OUTSIDE_TARGET_REGIONS", **before})
                continue
            if not a.allow_same_region and (target_region in regions or before["city"] in cities):
                record({"attempt": attempt, "status": "REGION_OR_CITY_ALREADY_TESTED", **before})
                continue
            row = {"attempt": attempt, "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                   **before, "requested_timeout_scale": a.probe_timeout_scale}
            if a.diagnostic_controls:
                row["direct_https_before"] = curl_control("https://mari-web.net/relay-check",f"{a.host}:{a.port}",True)
            try:
                row["stage"] = "start_vpn"
                ad("logcat","-c",timeout=10)
                start()
                row["stage"] = "independent_network_probe"
                row["android"] = probe()
                row["stage"] = "probe_complete"
            except Exception as e:
                row["error"] = type(e).__name__
            finally:
                row["core_log_counts"] = core_diagnostics()
                stop()
            if not assess(row.get("android", {})):
                try: row["same_ip_control"] = linux_control()
                except Exception as e: row["same_ip_control"] = {"error":type(e).__name__}
            if a.diagnostic_controls:
                row["direct_https_after"] = curl_control("https://mari-web.net/relay-check",f"{a.host}:{a.port}",True)
            try:
                after = geo()
                row["ip_after"] = after["ip"]
            except Exception:
                row["ip_after"] = None
            if row["ip_after"] != ip:
                uncertain += 1
                row["status"] = "UNSTABLE_PROXY"
                # Do not count a run whose egress changed during the test.
            else:
                if row.get("android", {}).get("error") == "ProbeTimeoutScaleNotApplied":
                    row["status"] = "DIAGNOSTIC_SETUP_ERROR"
                    record(row)
                    break
                seen.add(ip)
                cities.add(before["city"])
                regions.add(target_region)
                ok = assess(row.get("android", {}))
                row["status"] = "PASS" if ok else "FAIL"
                passed += int(ok)
                failed += int(not ok)
            record(row)
            if row["status"] == "FAIL" and len(seen) == 1 and not a.central_only:
                print("First Android test failed; stopping before spending more proxy traffic.", flush=True)
                break
    finally:
        stop()
        ad("shell", "run-as", PKG, "rm", "-f", "files/astro-pilot.json")
        # Clear the dedicated test APK's cached credentials. This is intentionally destructive
        # only to the test package, not the user's other VPN applications.
        ad("shell", "pm", "clear", PKG)
    record({"summary": True, "target": a.count, "unique_tested": len(seen),
            "passed": passed, "failed": failed, "unstable_attempts": uncertain,
            "cities": sorted(cities), "regions": sorted(regions),
            "central_only": a.central_only,
            "complete": len(seen) == a.count, "dns_leak_proven_absent": False})
    return 0 if len(seen) == a.count and failed == 0 else 1

if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        raise SystemExit("Stopped by operator.")
    except Exception as e:
        # Never print the exception text (it may include a private URL or proxy credentials).
        raise SystemExit("Test aborted: " + type(e).__name__ + ". Check ADB, proxy and private inputs.")
