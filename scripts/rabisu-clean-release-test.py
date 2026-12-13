import pathlib,subprocess,time,re
from android_device_test_support import *
def main():
    report("android_ready", sdk=adb("shell","getprop","ro.build.version.sdk").strip())
    vpn=next(pathlib.Path("V2rayNG/app/build/outputs/apk/playstore/release").rglob("*x86_64*.apk"))
    tester=next(pathlib.Path("V2rayNG/vpnprobe/build/outputs/apk/debug").glob("*.apk"))
    for p in (vpn,tester): adb("install","-r","-g",str(p),timeout=180)
    adb("shell","pm","clear",PKG)
    adb("shell","appops","set",PKG,"ACTIVATE_VPN","allow")
    adb("shell","am","start","-W","-n",ACT)
    wait_ui("Подключить")
    baseline=probe()
    report("baseline",vpn=baseline.get("vpn"),checks=baseline.get("checks"),dns=baseline.get("dns_resolution"))
    try:
        wait_ui("Подключить",click=True)
        wait_ui("Отключить",timeout=90)
        for i in range(2):
            r=probe()
            report("clean_release_traffic",attempt=i+1,vpn=r.get("vpn"),checks=r.get("checks"),dns=r.get("dns_resolution"))
            time.sleep(8)
        logs=adb("logcat","-d","-s","ManagedVPN:I")
        report("managed_status",events=re.findall(r"CONFIG_BOOTSTRAP_OK|CONFIG_BOOTSTRAP_FAILED|HEALTH_OK|HEALTH_FAILED|STOPPED|CHECKING",logs))
        c=r.get("checks",{})
        assert_stage("clean_release_acceptance",r.get("vpn") is True and c.get("exit",{}).get("ip")=="5.10.223.24" and c.get("google",{}).get("http")==204 and c.get("neutral",{}).get("http")==200)
        wait_ui("Отключить",click=True)
        wait_ui("Подключить")
        assert_stage("disconnect",probe().get("vpn") is False)
    finally:
        adb("shell","am","force-stop",PKG)
        adb("shell","pm","clear",PKG)
if __name__=="__main__": main()
