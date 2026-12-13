#!/usr/bin/env python3
"""Real Android UID traffic over a single Tula residential proxy and Rabisu IP endpoint.
No production server changes, no plaintext credential artifacts.
"""
import json,os,time,pathlib,subprocess,re,sys
from android_device_test_support import *
def main():
    data=json.loads((pathlib.Path(os.environ['RUNNER_TEMP'])/'live-input.json').read_text())
    host=data['proxy_host'];port=int(data['proxy_port'])
    user=data['proxy_user'];password=data['proxy_password'];uid=data['uuid']
    proxy=f'{host}:{port}'
    def geo():
        r=subprocess.run(['curl','-fsS','--connect-timeout','8','--max-time','15','--socks5-hostname',proxy,'--proxy-user',user+':'+password,'https://ipinfo.io/json'],capture_output=True,timeout=20,check=True)
        a=json.loads(r.stdout)
        return {k:a.get(k) for k in ('ip','city','region','country','org')}
    first=geo()
    report('android_test_configuration',target='5.10.223.24',transport='xhttp',tls_verification=True)
    assert_stage('tula_baseline',first['country']=='RU' and first['city'].lower()=='tula',geo=first)
    # Same residential session, verify public HTTPS subscription without logging secrets.
    sr=subprocess.run(['curl','-fsS','--connect-timeout','8','--max-time','20','--socks5-hostname',proxy,'--proxy-user',user+':'+password,data['subscription']],capture_output=True,timeout=25)
    valid=False
    if sr.returncode==0:
        try:
            import base64
            from urllib.parse import urlparse,parse_qs
            link=base64.b64decode(sr.stdout).decode().strip()
            u=urlparse(link);q=parse_qs(u.query)
            valid=u.scheme=='vless' and u.username==uid and u.hostname=='5.10.223.24' and u.port==443 and q.get('security')==['tls'] and q.get('type')==['xhttp']
        except Exception: pass
    assert_stage('tula_subscription_https',valid,curl_exit=sr.returncode)
    apks=list(pathlib.Path('pilot-apks').rglob('*.apk'))
    vpn=next(p for p in apks if 'x86_64' in p.name and 'vpnprobe' not in p.name)
    tester=next(pathlib.Path('V2rayNG/vpnprobe/build/outputs/apk/debug').glob('*.apk'))
    for p in (vpn,tester): adb('install','-r','-g',str(p),timeout=180)
    profile={'inbounds':[{'tag':'socks','listen':'127.0.0.1','port':10808,'protocol':'socks','settings':{'auth':'noauth','udp':True}}],'outbounds':[{'tag':'proxy','protocol':'vless','settings':{'vnext':[{'address':'5.10.223.24','port':443,'users':[{'id':uid,'encryption':'none'}]}]},'streamSettings':{'network':'xhttp','security':'tls','tlsSettings':{'serverName':'5.10.223.24','alpn':['h2']},'xhttpSettings':{'path':'/vpn/','mode':'packet-up'}}}],'routing':{'rules':[]}}
    payload=json.dumps({'profile':profile,'astro':{'host':host,'port':port,'user':user,'password':password}}).encode()
    adb('shell','appops','set',PKG,'ACTIVATE_VPN','allow')
    adb('shell','am','force-stop',PKG)
    adb('shell','-T',f"run-as {PKG} sh -c 'mkdir -p files; cat > files/astro-pilot.json'",data=payload)
    adb('shell','am','start','-W','-n',ACT)
    wait_ui('Подключить',click=True)
    wait_ui('Отключить',timeout=90)
    def validate(stage):
        r=probe();c=r.get('checks',{})
        ok=r.get('vpn') is True and c.get('exit',{}).get('ip')=='5.10.223.24'
        for name,expected in [('neutral',200),('google',204)]:
            ok=ok and c.get(name,{}).get('http')==expected
        report(stage,passed=bool(ok),vpn=r.get('vpn'),checks={k:{'http':v.get('http'),'ip':v.get('ip')} for k,v in c.items() if isinstance(v,dict)})
        return bool(ok)
    try:
        results=[validate('live_android_initial')]
        time.sleep(20)
        results.append(validate('live_android_sustained'))
        wait_ui('Отключить',click=True);wait_ui('Подключить')
        off=probe();assert_stage('live_android_disconnect',off.get('vpn') is False)
        wait_ui('Подключить',click=True);wait_ui('Отключить',timeout=90)
        results.append(validate('live_android_reconnect'))
        last=geo()
        assert_stage('tula_session_stable',last['ip']==first['ip'],geo=last)
        assert_stage('live_android_acceptance',all(results),runs=results)
    finally:
        adb('shell','am','force-stop',PKG)
        adb('shell','pm','clear',PKG)
if __name__=='__main__':
    try: main()
    except Exception as e:
        report('failure',passed=False,error=type(e).__name__)
        sys.exit(1)
