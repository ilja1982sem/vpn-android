#!/usr/bin/env python3
"""Matched sequential Android and Linux control on one sticky residential session."""
import base64, json, os, pathlib, re, subprocess, time, sys
from android_device_test_support import *
ROOT=pathlib.Path(os.environ['RUNNER_TEMP'])
CASES=[
    ('exit','1.1.1.1','/cdn-cgi/trace',200),
    ('yandex','yandex.ru','/robots.txt',200),
    ('google','www.google.com','/generate_204',204),
    ('youtube','www.youtube.com','/robots.txt',200),
    ('chatgpt','chatgpt.com','/',200),
    ('ya','ya.ru','/robots.txt',200),
    ('vk','vk.com','/robots.txt',200),
    ('mail','mail.ru','/robots.txt',200),
    ('telegram','web.telegram.org','/',200)]
UA='Mozilla/5.0 (compatible; NetworkDiagnostic/1.0)'
def main():
    data=json.loads((ROOT/'live-input.json').read_text())
    host=data['proxy_host'];port=int(data['proxy_port'])
    user=data['proxy_user'];password=data['proxy_password'];uid=data['uuid']
    env={k:v for k,v in os.environ.items() if not k.lower().endswith('_proxy')}
    proxy=f'{host}:{port}'
    def curl(endpoint,url,auth=False):
        args=['curl','-q','-sS','--http1.1','--connect-timeout','16','--max-time','30','--max-filesize','131072','--user-agent',UA,'-H','Connection: close','-H','Accept-Encoding: identity','--socks5-hostname',endpoint]
        if auth: args+=['--proxy-user',user+':'+password]
        args+=['-w','\n%{http_code} %{time_namelookup} %{time_connect} %{time_appconnect} %{time_starttransfer} %{time_total}',url]
        r=subprocess.run(args,env=env,capture_output=True,timeout=35)
        body,_,tail=r.stdout.rpartition(b'\n')
        vals=tail.split()
        row={'curl_exit':r.returncode,'http':0}
        if len(vals)==6:
            row['http']=int(vals[0]);row.update({k:round(float(v)*1000) for k,v in zip(('dns_ms','tcp_ms','tls_ms','ttfb_ms','total_ms'),vals[1:])})
        return row,body
    def geo():
        row,body=curl(proxy,'https://ipinfo.io/json',True)
        if row['http']!=200: raise RuntimeError('geo control failed')
        a=json.loads(body)
        return {k:a.get(k) for k in ('ip','city','region','country','org')}
    first=geo()
    assert_stage('tula_baseline',first['country']=='RU' and first['city'].lower()=='tula',geo=first)
    apks=list(pathlib.Path('pilot-apks').rglob('*.apk'))
    vpn=next(p for p in apks if 'x86_64' in p.name and 'vpnprobe' not in p.name)
    tester=next(pathlib.Path('V2rayNG/vpnprobe/build/outputs/apk/debug').glob('*.apk'))
    for p in (vpn,tester): adb('install','-r','-g',str(p),timeout=180)
    out={'tag':'proxy','protocol':'vless','settings':{'vnext':[{'address':'mari-web.net','port':443,'users':[{'id':uid,'encryption':'none'}]}]},'streamSettings':{'network':'xhttp','security':'tls','tlsSettings':{'serverName':'mari-web.net','alpn':['h2']},'xhttpSettings':{'host':'mari-web.net','path':'/6j4tsq','mode':'packet-up'}}}
    profile={'inbounds':[{'tag':'socks','listen':'127.0.0.1','port':10808,'protocol':'socks','settings':{'auth':'noauth','udp':True}}],'outbounds':[out],'routing':{'rules':[]}}
    payload=json.dumps({'profile':profile,'astro':{'host':host,'port':port,'user':user,'password':password}}).encode()
    import copy
    policy=pathlib.Path('V2rayNG/app/src/main/java/com/v2ray/ang/handler/ManagedProfilePolicy.kt').read_text()
    def constant(name):return json.loads(re.search(r'const val '+name+r' = """(.*?)"""',policy).group(1))
    linux=copy.deepcopy(profile)
    linux['inbounds'][0]['port']=10980
    linux['inbounds'][0]['settings']['udp']=False
    linux['outbounds'][0]['streamSettings']['sockopt']={'dialerProxy':'astro-test'}
    for tag in ('direct','astro-test'):
        linux['outbounds'].append({'tag':tag,'protocol':'socks','settings':{'servers':[{'address':host,'port':port,'users':[{'user':user,'pass':password}]}]}})
    linux['outbounds'].append(constant('DNS_OUT_JSON'))
    linux['routing']=constant('ROUTING_JSON');linux['dns']=constant('DNS_JSON')
    d=ROOT/'fixture';linux['log']={'loglevel':'warning','access':str(d/'matched-access.log')}
    path=d/'matched-config.json';path.write_text(json.dumps(linux));path.chmod(0o600)
    binary=str(d/'xray')
    run([binary,'run','-test','-config',str(path)])
    proc=subprocess.Popen([binary,'run','-config',str(path)],cwd=d,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    try:
        time.sleep(2)
        assert_stage('linux_core_ready',proc.poll() is None)
        adb('shell','appops','set',PKG,'ACTIVATE_VPN','allow')
        adb('shell','am','force-stop',PKG)
        adb('shell','-T',f"run-as {PKG} sh -c 'mkdir -p files; cat > files/astro-pilot.json'",data=payload)
        adb('shell','am','start','-W','-n',ACT)
        wait_ui('Подключить',click=True);wait_ui('Отключить',timeout=90)
        time.sleep(3)
        def one(name):
            # One independent process per target. Kill it before the next request.
            adb('shell','am','force-stop','net.mariweb.vpnprobe')
            s=adb('shell','am','instrument','-w','-e','probe_target',name,PROBE,timeout=45)
            m=re.search(r'probe_json_b64=([A-Za-z0-9+/=]+)',s)
            if not m: return {'error':'MissingProbeResult'}
            return json.loads(base64.b64decode(m.group(1)))
        results=[]
        for cycle in (1,2):
            if cycle==2:
                wait_ui('Отключить',click=True);wait_ui('Подключить')
                off=one('exit')
                assert_stage('android_disconnect',off.get('vpn') is False)
                wait_ui('Подключить',click=True);wait_ui('Отключить',timeout=90)
                time.sleep(3)
            for name,domain,route,expected in CASES:
                l,body=curl('127.0.0.1:10980','https://'+domain+route)
                if name=='exit':
                    ip=re.search(rb'(?m)^ip=([^\r\n]+)',body)
                    l['ip']=ip.group(1).decode() if ip else None
                time.sleep(1)
                a=one(name); ac=a.get('checks',{}).get(name,{})
                lp=l.get('http')==expected and (name!='exit' or l.get('ip')=='217.160.191.176')
                ap=a.get('vpn') is True and ac.get('http')==expected and (name!='exit' or ac.get('ip')=='217.160.191.176')
                report('matched_target',cycle=cycle,target=name,linux_pass=lp,android_pass=ap,linux=l,android=ac,vpn=a.get('vpn'))
                results.append((lp,ap))
                time.sleep(1)
            g=geo()
            assert_stage('tula_ip_stability',g['ip']==first['ip'],cycle=cycle,geo=g)
        assert_stage('matched_acceptance',all(l and a for l,a in results),linux_pass=sum(l for l,a in results),android_pass=sum(a for l,a in results),total=len(results))
    finally:
        adb('shell','am','force-stop',PKG)
        adb('shell','pm','clear',PKG)
        proc.terminate();proc.wait(timeout=10)
        path.unlink(missing_ok=True)
if __name__=='__main__':
    try: main()
    except Exception as e:
        report('failure',passed=False,error=type(e).__name__)
        sys.exit(1)
