#!/usr/bin/python3 -I
"""Restricted root release controller. No arbitrary commands, paths or source uploads."""
import base64, fcntl, hashlib, json, os, re, secrets, shutil, sqlite3, subprocess, sys
import tempfile, time, urllib.error, urllib.request, uuid, zipfile, socket, traceback
from pathlib import Path

BASE=Path('/var/lib/rouge-release')
SIGN=Path('/var/lib/rouge-signing')
TOOLS=Path('/opt/rouge-android-sdk/build-tools/37.0.0')
APP=Path('/opt/rouge-registry')
DB=Path('/var/lib/rouge-registry/users.sqlite3')
DOWNLOADS=Path('/var/www/rouge-downloads')
XRAY=Path('/usr/local/etc/xray/config.json')
NGINX=Path('/etc/nginx/conf.d/vpn-sub.conf')
INCLUDE=Path('/etc/nginx/rouge-individual-locations.conf')
ORIGIN='https://5.10.223.24:8443'
ENV={'PATH':str(TOOLS)+':/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin','HOME':'/root','LC_ALL':'C.UTF-8'}
PLACEHOLDER='00000000-0000-4000-8000-000000000001'
MAX_ANDROID=160*1024*1024
MAX_WINDOWS=80*1024*1024
sys.path.insert(0,str(APP))

def run(args, timeout=60, **kwargs):
    return subprocess.run([str(x) for x in args],check=True,timeout=timeout,**kwargs)

def write_private(path,data):
    with tempfile.NamedTemporaryFile(dir=path.parent,delete=False) as f:
        name=Path(f.name)
        f.write(data); f.flush(); os.fsync(f.fileno())
    try:
        os.chmod(name,0o600); os.replace(name,path)
    finally: name.unlink(missing_ok=True)

def public():
    from cryptography.hazmat.primitives import serialization
    key=serialization.load_pem_private_key((SIGN/'windows.pem').read_bytes(),(SIGN/'windows.pass').read_bytes().strip())
    pub=key.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw).hex()
    ch=(SIGN/'windows.channel').read_text().strip()
    if not re.fullmatch('[a-f0-9]{64}',ch): raise ValueError('Invalid Windows channel')
    return {'windowsPublicKey':pub,'windowsChannel':ch}

def init_keys():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives import serialization
    SIGN.mkdir(mode=0o700,exist_ok=True)
    if SIGN.stat().st_uid!=0 or SIGN.stat().st_mode&0o077: raise PermissionError('Signing directory permissions')
    names=['android.p12','android.pass','windows.pem','windows.pass','windows.channel']
    present=[(SIGN/n).exists() for n in names]
    if all(present): public(); return
    if any(present): raise RuntimeError('Incomplete signing key set; do not overwrite')
    # Generate in a private directory and publish complete files only.
    with tempfile.TemporaryDirectory(dir=SIGN) as tmp:
        tmp=Path(tmp); pwd=secrets.token_hex(32); winpwd=secrets.token_hex(32).encode()
        env=dict(os.environ,ROUGE_KS_PASS=pwd,ROUGE_KEY_PASS=pwd)
        run(['keytool','-genkeypair','-keystore',tmp/'android.p12','-storetype','PKCS12',
             '-storepass:env','ROUGE_KS_PASS','-keypass:env','ROUGE_KEY_PASS','-alias','rouge-personal',
             '-keyalg','RSA','-keysize','3072','-validity','10000','-dname','CN=Rouge VPN Personal'],
             env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        (tmp/'android.pass').write_text(pwd+'\n')
        (tmp/'windows.pass').write_bytes(winpwd+b'\n')
        (tmp/'windows.pem').write_bytes(Ed25519PrivateKey.generate().private_bytes(
            serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.BestAvailableEncryption(winpwd)))
        (tmp/'windows.channel').write_text(secrets.token_hex(32)+'\n')
        for n in names: os.chmod(tmp/n,0o600);os.replace(tmp/n,SIGN/n)
    public()

def validate_android(path):
    from personalize_android import ASSET,CAPABLE,MARKER,UPDATE_ASSET,LEGACY_UPDATE,release_info
    info=release_info(path)
    with zipfile.ZipFile(path) as z:
        names=z.namelist()
        if len(set(names))!=len(names) or z.read(CAPABLE)!=b'1\n' or any(n in names for n in (MARKER,UPDATE_ASSET,LEGACY_UPDATE)):
            raise ValueError('Wrong APK template')
        if not all('lib/'+abi+'/libgojni.so' in names for abi in ('arm64-v8a','armeabi-v7a','x86','x86_64')):
            raise ValueError('Universal APK required')
        profile=json.loads(z.read(ASSET));out=[v for v in profile['outbounds'] if v['protocol']=='vless']
        if len(out)!=1: raise ValueError('Wrong VLESS template')
        servers=out[0]['settings']['vnext']
        if len(servers)!=1 or servers[0]['address']!='5.10.223.24' or servers[0]['users']!=[{'id':PLACEHOLDER,'encryption':'none'}]:
            raise ValueError('Template must contain only placeholder identity')
    return info

def receive(kind):
    limit=MAX_ANDROID if kind=='android' else MAX_WINDOWS
    dest=BASE/('template.apk' if kind=='android' else 'windows.exe')
    meta=None
    if kind=='windows':
        header=sys.stdin.buffer.readline(256)
        if not header.endswith(b'\n'): raise ValueError('Missing Windows release metadata')
        meta=json.loads(header)
        if set(meta)!={'versionCode','versionName'} or type(meta['versionCode'])!=int or not 1<=meta['versionCode']<=100000000 or not isinstance(meta['versionName'],str) or not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+(?:-[a-z0-9.-]+)?',meta['versionName']) or len(meta['versionName'])>40:
            raise ValueError('Invalid Windows version')
    with tempfile.NamedTemporaryFile(dir=BASE,delete=False) as f:
        tmp=Path(f.name)
        try:
            n=0
            while True:
                block=sys.stdin.buffer.read(1024*1024)
                if not block: break
                n+=len(block)
                if n>limit: raise ValueError('Upload exceeds limit')
                f.write(block)
            f.flush();os.fsync(f.fileno())
            if not n: raise ValueError('Empty upload')
            if kind=='android':
                info=validate_android(tmp)
            else:
                data=tmp.read_bytes(); signing_metadata=public()
                if not data.startswith(b'MZ') or not all(v.encode() in data for v in signing_metadata.values()) or PLACEHOLDER.encode() not in data:
                    raise ValueError('Windows installer missing approved personal update metadata')
            os.replace(tmp,dest)
            if meta is not None: write_private(BASE/'windows-version.json',json.dumps(meta).encode())
        finally: tmp.unlink(missing_ok=True)
    print('ROUGE_UPLOAD_'+kind.upper()+'_PASS',flush=True)

def sign_template():
    from personalize_android import cert, release_info
    source=BASE/'template.apk'; validate_android(source)
    env=dict(os.environ,ROUGE_KS_PASS=(SIGN/'android.pass').read_text().strip(),ROUGE_KEY_PASS=(SIGN/'android.pass').read_text().strip())
    with tempfile.TemporaryDirectory(dir=BASE) as td:
        aligned=Path(td)/'aligned.apk';signed=Path(td)/'signed.apk'
        run(['zipalign','-P','16','-f','4',source,aligned],timeout=180)
        run(['apksigner','sign','--ks',SIGN/'android.p12','--ks-key-alias','rouge-personal',
             '--ks-pass','env:ROUGE_KS_PASS','--key-pass','env:ROUGE_KEY_PASS','--out',signed,aligned],env=env,timeout=180)
        run(['zipalign','-c','-P','16','4',signed],timeout=180)
        fingerprint=cert(signed);release_info(signed)
        os.replace(signed,BASE/'signed-template.apk')
    return env,fingerprint

def windows_release(directory):
    from cryptography.hazmat.primitives import serialization
    data=(BASE/'windows.exe').read_bytes()
    meta=json.loads((BASE/'windows-version.json').read_text());code=meta['versionCode'];name=meta['versionName']
    key=serialization.load_pem_private_key((SIGN/'windows.pem').read_bytes(),(SIGN/'windows.pass').read_bytes().strip())
    digest=hashlib.sha256(data).hexdigest()
    message=f'RougeVPN-Individual-Windows-v1\n{code}\n{name}\n{len(data)}\n{digest}\n'.encode()
    manifest={'versionCode':code,'versionName':name,'size':len(data),'sha256':digest,'signature':base64.b64encode(key.sign(message)).decode()}
    target=directory/'windows-updates'/public()['windowsChannel']
    target.mkdir(parents=True,exist_ok=True)
    (target/f'Rouge-VPN-Setup-{code}-x64.exe').write_bytes(data)
    (target/'latest.json').write_text(json.dumps(manifest,separators=(',',':'))+'\n')
    (directory/'windows.exe').write_bytes(data)

def web_permissions(directory):
    import grp
    gid=grp.getgrnam('www-data').gr_gid
    for p in (directory,*directory.rglob('*')):
        os.chown(p,0,gid); os.chmod(p,0o750 if p.is_dir() else 0o640)

class DownloadHealthError(RuntimeError):
    def __init__(self, phase, detail):
        self.phase=phase
        self.detail=detail
        super().__init__(phase+' '+detail)

def verify_health(token,identifier,key):
    from personalize_android import update_url
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
    def check(phase,url,method,valid):
        try:
            with opener.open(urllib.request.Request(url,method=method),timeout=10) as result:
                if result.status!=200:
                    raise DownloadHealthError(phase,'HTTP_'+str(result.status))
                if not valid(result):
                    raise DownloadHealthError(phase,'INVALID_RESPONSE')
        except urllib.error.HTTPError as error:
            raise DownloadHealthError(phase,'HTTP_'+str(error.code)) from None
        except (urllib.error.URLError, OSError, ValueError) as error:
            raise DownloadHealthError(phase,type(error).__name__) from None
    for platform,filename in (('android',f'android-{identifier}.apk'),('windows','windows.exe')):
        path='/install/'+token+'/'+platform
        check('gateway_'+platform,'http://127.0.0.1:18765'+path,'HEAD',
              lambda r: r.headers.get('X-Accel-Redirect')=='/_rouge_private_files/'+filename)
        check('https_'+platform,ORIGIN+path,'HEAD',
              lambda r: int(r.headers.get('Content-Length','0'))>0)
    check('https_android_update',update_url(identifier,key),'GET',
          lambda r: json.load(r)['versionCode']>0)

def wait_for_download_health(users,timeout=45):
    # systemd Type=simple and nginx reload can return before the listener or
    # replacement workers are ready. Keep issuance closed on persistent errors.
    deadline=time.monotonic()+timeout
    previous=None
    while True:
        try:
            for identifier,token,key in users:
                verify_health(token,identifier,key)
            print('ROUGE_PERSONAL_DOWNLOADS_PASS',flush=True)
            return
        except DownloadHealthError as error:
            current=(error.phase,error.detail)
            if current!=previous:
                # The phase and status are deliberately independent of the URL/token.
                print('ROUGE_DOWNLOAD_HEALTH_WAIT',*current,flush=True)
                previous=current
            remaining=deadline-time.monotonic()
            if remaining<=0:
                print('ROUGE_DOWNLOAD_HEALTH_FAILED',*current,flush=True)
                raise
            time.sleep(min(1,remaining))

def live_probe(identity):
    """Actual TLS/XHTTP tunnel; never print config, UUID or proxy credentials."""
    from personalize_android import ASSET
    with zipfile.ZipFile(BASE/'template.apk') as z: profile=json.loads(z.read(ASSET))
    profile['outbounds'][0]['settings']['vnext'][0]['users'][0]['id']=str(uuid.UUID(identity))
    with socket.socket() as sock:
        sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
    profile['inbounds'][0]['port']=port
    with tempfile.TemporaryDirectory(dir=BASE) as td:
        path=Path(td)/'probe.json'; path.write_text(json.dumps(profile))
        client=subprocess.Popen(['/usr/local/bin/xray','run','-config',str(path)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        try:
            for _ in range(50):
                if client.poll() is not None: raise RuntimeError('Probe client exited')
                try:
                    with socket.create_connection(('127.0.0.1',port),timeout=.2): break
                except OSError: time.sleep(.1)
            else: raise RuntimeError('Probe SOCKS did not start')
            run(['curl','--fail','--silent','--max-time','20','--retry','1','--socks5-hostname',f'127.0.0.1:{port}',
                 'https://www.cloudflare.com/cdn-cgi/trace'],timeout=50,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        finally:
            client.terminate()
            try: client.wait(timeout=5)
            except subprocess.TimeoutExpired: client.kill();client.wait()

def apply_nginx_include(original):
    text=original.decode()
    if 'rouge-individual-locations.conf' in text: raise RuntimeError('Existing personal include requires review')
    pattern=r'(?m)^([ \t]*)listen[ \t]+(?:0\.0\.0\.0:)?8443[ \t]+ssl(?:[ \t]+[^;\n]+)?;[ \t]*$'
    matches=list(re.finditer(pattern,text))
    if len(matches)!=1: raise RuntimeError('Expected exactly one existing HTTPS listen directive on port 8443')
    m=matches[0]
    return (text[:m.end()]+'\n'+m[1]+'include '+str(INCLUDE)+';'+text[m.end():]).encode()

def activate():
    from registry import connect, create
    from deploy import atomic, service_state, wait_for_running
    from xray_sync import ADOPT_TAG
    from personalize_android import publish_release
    flag=BASE/'approve-pilot'
    if (BASE/'activated').exists(): raise RuntimeError('Pilot already activated; no implicit restart')
    if not flag.is_file(): raise PermissionError('One-time root approval for brief Xray restart missing')
    if not all((BASE/n).is_file() for n in ('template.apk','windows.exe','windows-version.json')): raise RuntimeError('Release templates missing')
    with connect(DB) as db:
        if db.execute('select count(*) from users').fetchone()[0]: raise RuntimeError('Expected empty initial registry')
    if any(p.is_file() for p in DOWNLOADS.iterdir()): raise RuntimeError('Unexpected existing personal release files')
    original=XRAY.read_bytes(); nginx_original=NGINX.read_bytes()
    config=json.loads(original)
    targets=[i for i in config['inbounds'] if i.get('protocol')=='vless' and str(i.get('port'))=='443']
    if len(targets)!=1 or not targets[0]['settings']['clients']: raise RuntimeError('Expected one existing VLESS listener and legacy clients')
    existing=targets[0]['settings']['clients']; tag=targets[0].get('tag') or ADOPT_TAG
    args=['--adopt-untagged'] if not targets[0].get('tag') else []
    backup=Path(tempfile.mkdtemp(prefix='pilot-',dir='/root/rouge-backups'))
    shutil.copy2(XRAY,backup/'xray.json');shutil.copy2(NGINX,backup/'nginx.conf')
    with sqlite3.connect(DB) as source, sqlite3.connect(backup/'registry.db') as target: source.backup(target)
    # Establish a baseline with the actual old credential before any live change.
    live_probe(existing[0]['id'])
    print('ROUGE_LEGACY_BASELINE_PASS',flush=True)
    env,fingerprint=sign_template()
    print('ROUGE_ANDROID_TEMPLATE_SIGNED',flush=True)
    os.environ.update({k:v for k,v in env.items() if k.startswith('ROUGE_')})
    new_nginx=apply_nginx_include(nginx_original)
    users=[]; modified_nginx=False; deployed=False; nginx_reloaded=False; published=[]
    try:
        with connect(DB) as db:
            for label in ('Rouge pilot A','Rouge pilot B'):
                identifier,token=create(db,label)
                key=db.execute('select vpn_uuid from users where id=?',(identifier,)).fetchone()[0]
                users.append((identifier,token,key))
        # Sign both recipients before the brief live restart. Nothing is exposed yet.
        with tempfile.TemporaryDirectory(dir=BASE) as td:
            stage=Path(td)
            for identifier,token,key in users:
                publish_release(BASE/'signed-template.apk',stage,identifier,key,SIGN/'android.p12','rouge-personal')
            windows_release(stage);web_permissions(stage)
            print('ROUGE_PILOT_INSTALLERS_SIGNED',flush=True)
            if INCLUDE.exists(): raise RuntimeError('Personal nginx include already exists')
            shutil.copyfile(APP/'nginx-locations.conf',INCLUDE)
            INCLUDE.chmod(0o644)
            modified_nginx=True
            atomic(NGINX,new_nginx,NGINX.stat())
            run(['nginx','-t'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            print('ROUGE_NGINX_CONFIG_PASS',flush=True)
            # Approval is consumed even if a subsequent operation fails.
            flag.unlink()
            run([sys.executable,APP/'deploy.py','--db',DB,'--config',XRAY,'--tag',tag,*args],timeout=240)
            deployed=True
            actual=json.loads(XRAY.read_bytes())
            actual_clients=next(i['settings']['clients'] for i in actual['inbounds'] if i.get('tag')==tag)
            if any(client not in actual_clients for client in existing): raise RuntimeError('Legacy authorization lost')
            live_probe(existing[0]['id'])
            for identifier,token,key in users: live_probe(key)
            print('ROUGE_LIVE_LEGACY_AND_TWO_PERSONAL_PASS',flush=True)
            for item in stage.iterdir():
                target=DOWNLOADS/item.name
                if target.exists(): raise RuntimeError('Unexpected preexisting release file')
                # Cross-filesystem safe publication on the same target filesystem.
                published.append(target)
                if item.is_dir(): shutil.copytree(item,target);web_permissions(target)
                else: shutil.copy2(item,target);web_permissions(target)
            import pwd
            account=pwd.getpwnam('rouge-registry')
            for item in DB.parent.iterdir():
                if item.is_file(): os.chown(item,account.pw_uid,account.pw_gid)
            run(['systemctl','start','rouge-gateway.service'])
            run(['systemctl','reload','nginx']);nginx_reloaded=True
            wait_for_download_health(users)
            run(['systemctl','enable','--now','rouge-gateway.service','rouge-stats.timer'])
            links=''.join(f'Пилот {i}:\nAndroid: {ORIGIN}/install/{t}/android\nWindows: {ORIGIN}/install/{t}/windows\n\n' for i,t,k in users)
            write_private(Path('/root/rouge-pilot-links.txt'),links.encode())
            write_private(BASE/'activated',json.dumps({'androidCertificate':fingerprint,'users':[i for i,t,k in users]}).encode())
            print('ROUGE_PILOT_ACTIVATED; links are private at /root/rouge-pilot-links.txt',flush=True)
    except BaseException:
        # Fail closed. Restore only our own deployment and retain the root backup.
        subprocess.run(['systemctl','disable','--now','rouge-gateway.service','rouge-stats.timer'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        if modified_nginx:
            atomic(NGINX,nginx_original,NGINX.stat()); INCLUDE.unlink(missing_ok=True)
            run(['nginx','-t'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            if nginx_reloaded: run(['systemctl','reload','nginx'])
        if deployed:
            before=service_state().get('InvocationID','')
            atomic(XRAY,original,XRAY.stat());run(['/usr/local/bin/xray','run','-test','-config',XRAY],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            run(['systemctl','restart','xray'],timeout=30)
            wait_for_running(XRAY,'/usr/local/bin/xray',original,before)
        for target in published:
            if target.is_dir(): shutil.rmtree(target)
            else: target.unlink(missing_ok=True)
        with connect(DB) as db:
            db.execute('DELETE FROM deployment_gate') if db.execute("SELECT 1 FROM sqlite_master WHERE name='deployment_gate'").fetchone() else None
            db.execute('DELETE FROM deployed') if db.execute("SELECT 1 FROM sqlite_master WHERE name='deployed'").fetchone() else None
            db.execute('DELETE FROM events')
            db.execute('DELETE FROM users')
        raise
    finally:
        # Restore owner for SQLite files before the unprivileged services access them.
        import pwd
        account=pwd.getpwnam('rouge-registry')
        for item in DB.parent.iterdir():
            if item.is_file(): os.chown(item,account.pw_uid,account.pw_gid)

def update_active():
    from registry import connect
    from activation import confirmed,schema
    from personalize_android import publish_release, release_info
    if not (BASE/'activated').is_file(): raise RuntimeError('No activated pilot')
    with connect(DB) as db:
        schema(db)
        users=[row for row in db.execute('select * from users where revoked is null order by id') if confirmed(db,row)]
    if not users: raise RuntimeError('No confirmed personal users')
    android=validate_android(BASE/'template.apk')
    win=json.loads((BASE/'windows-version.json').read_text())
    current=DOWNLOADS/'windows-updates'/public()['windowsChannel']/'latest.json'
    oldwin=json.loads(current.read_text())
    if win['versionCode']<oldwin['versionCode']: raise ValueError('Windows rollback refused')
    new_android=[]
    for row in users:
        old=json.loads((DOWNLOADS/f"android-{row['id']}-latest.json").read_text())
        if android['versionCode']<old['versionCode']: raise ValueError('Android rollback refused')
        if android['versionCode']>old['versionCode']: new_android.append(row)
    if new_android:
        env,_=sign_template()
        os.environ.update({k:v for k,v in env.items() if k.startswith('ROUGE_')})
        for row in new_android:
            publish_release(BASE/'signed-template.apk',DOWNLOADS,row['id'],row['vpn_uuid'],SIGN/'android.p12','rouge-personal')
    if win['versionCode']>oldwin['versionCode']:
        with tempfile.TemporaryDirectory(dir=DOWNLOADS) as d:
            d=Path(d);windows_release(d);web_permissions(d)
            source=d/'windows-updates'/public()['windowsChannel']
            target=current.parent
            name=f"Rouge-VPN-Setup-{win['versionCode']}-x64.exe"
            os.replace(source/name,target/name)
            os.replace(d/'windows.exe',DOWNLOADS/'windows.exe')
            os.replace(source/'latest.json',current)
    print('ROUGE_PERSONAL_UPDATES_PASS; no Xray restart',flush=True)

def main():
    if os.geteuid()!=0 or len(sys.argv)!=2 or sys.argv[1] not in ('init','public','android','windows','activate'): raise PermissionError('Invalid release operation')
    os.umask(0o077);os.environ.clear();os.environ.update(ENV)
    BASE.mkdir(mode=0o700,exist_ok=True)
    if BASE.stat().st_uid!=0 or BASE.stat().st_mode&0o077: raise PermissionError('Release directory permissions')
    with (BASE/'lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        command=sys.argv[1]
        if command=='init': init_keys();print('ROUGE_SIGNING_READY')
        elif command=='public': print(json.dumps(public(),separators=(',',':')))
        elif command in ('android','windows'): receive(command)
        elif (BASE/'activated').exists(): update_active()
        else: activate()

if __name__=='__main__':
    try: main()
    except Exception as error:
        # No tokens, profile, signing password or private exception messages in Actions logs.
        frame=traceback.extract_tb(error.__traceback__)[-1]
        print('Rouge release stopped:',type(error).__name__,Path(frame.filename).name,frame.lineno,file=sys.stderr)
        sys.exit(1)
