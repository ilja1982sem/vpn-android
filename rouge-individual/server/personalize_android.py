"""Offline APK personalization; signer credentials never enter the web process."""
import argparse, hashlib, json, os, re, subprocess, tempfile, uuid, zipfile, grp
from pathlib import Path
from registry import connect, update_digest
from activation import schema, confirmed
ASSET='assets/managed-profile.json'
MARKER='assets/rouge-individual-v1.txt'
CAPABLE='assets/rouge-personal-capable-v1.txt'
UPDATE_ASSET='assets/rouge-personal-update-url.txt'
LEGACY_UPDATE='assets/rouge-release-url.txt'
MAX_APK=160*1024*1024
ORIGIN='https://5.10.223.24:8443'

def update_url(user_id,key):
    if not isinstance(user_id,int) or not 1<=user_id<10**18: raise ValueError('Invalid user identifier')
    return f'{ORIGIN}/install/update/{user_id}/{update_digest(key)}/latest.json'

def rewrite(source,target,key,user_id=None):
    key=str(uuid.UUID(key))
    if uuid.UUID(key).int==0: raise ValueError('Invalid personal UUID')
    with zipfile.ZipFile(source) as src, zipfile.ZipFile(target,'w') as dst:
        names=src.namelist()
        if len(names)!=len(set(names)) or names.count(ASSET)!=1 or MARKER in names or UPDATE_ASSET in names: raise ValueError('Invalid template')
        if CAPABLE not in names or src.read(CAPABLE)!=b'1\n': raise ValueError('Template lacks personal profile support')
        profile=json.loads(src.read(ASSET))
        out=profile['outbounds']; v=[o for o in out if o['protocol']=='vless']
        if len(v)!=1: raise ValueError('Expected one VLESS outbound')
        servers=v[0]['settings']['vnext']
        if len(servers)!=1 or len(servers[0]['users'])!=1: raise ValueError('Ambiguous credential')
        servers[0]['users'][0]['id']=key
        for item in src.infolist():
            if item.filename==LEGACY_UPDATE: continue
            if re.fullmatch(r'META-INF/(MANIFEST\.MF|[^/]+\.(SF|RSA|DSA|EC))',item.filename,re.I): continue
            dst.writestr(item,json.dumps(profile,separators=(',',':')).encode() if item.filename==ASSET else src.read(item))
        dst.writestr(MARKER,b'1\n')
        if user_id is not None: dst.writestr(UPDATE_ASSET,update_url(user_id,key)+'\n')
def verified_signer_digest(output):
    # Build-tools <=36 report numbered signers; 37 reports each verified
    # signature scheme separately. All schemes must use the same certificate.
    # Do not silently accept rotated/multiple certificates or a source stamp.
    fingerprints=set()
    for line in output.splitlines():
        if 'certificate SHA-256 digest:' not in line:
            continue
        if line.startswith('Source Stamp Signer'):
            continue
        match=re.fullmatch(
            r'(?:Signer #\d+|V[1234](?:\.\d+)? Signer(?: #\d+)?):? certificate SHA-256 digest: ([0-9a-fA-F]{64})',
            line.strip())
        if not match:
            raise ValueError('Unsupported APK signer certificate output: '+line.split('certificate SHA-256 digest:')[0][:100])
        fingerprints.add(match.group(1).lower())
    if len(fingerprints)!=1: raise ValueError('Expected one verified signer certificate across all schemes')
    return fingerprints.pop()
def cert(apk):
    output=subprocess.check_output(['apksigner','verify','--print-certs',str(apk)],text=True)
    return verified_signer_digest(output)
def publish(template,output,key,keystore,alias,user_id=None):
    key=str(uuid.UUID(key))
    output=Path(output); output.parent.mkdir(parents=True,exist_ok=True)
    expected=cert(template)
    with tempfile.TemporaryDirectory(dir=output.parent) as tmp:
        raw=Path(tmp)/'raw.apk'; aligned=Path(tmp)/'aligned.apk'; signed=Path(tmp)/'signed.apk'
        rewrite(template,raw,key,user_id)
        subprocess.run(['zipalign','-P','16','-f','4',str(raw),str(aligned)],check=True)
        subprocess.run(['apksigner','sign','--ks',str(keystore),'--ks-key-alias',alias,'--ks-pass','env:ROUGE_KS_PASS','--key-pass','env:ROUGE_KEY_PASS','--out',str(signed),str(aligned)],check=True)
        if cert(signed)!=expected: raise ValueError('Signing certificate changed')
        subprocess.run(['zipalign','-c','-P','16','4',str(signed)],check=True)
        with zipfile.ZipFile(signed) as z:
            if z.read(MARKER)!=b'1\n': raise ValueError('Invalid personal marker')
            if user_id is not None and z.read(UPDATE_ASSET).decode().strip()!=update_url(user_id,key): raise ValueError('Wrong personal update channel')
            if LEGACY_UPDATE in z.namelist(): raise ValueError('Legacy release channel in personal APK')
            proxies=[o for o in json.loads(z.read(ASSET))['outbounds'] if o['protocol']=='vless']
            if len(proxies)!=1 or proxies[0]['settings']['vnext'][0]['users'][0]['id']!=key: raise ValueError('Wrong credential')
        os.chown(signed,-1,grp.getgrnam('www-data').gr_gid)
        os.chmod(signed,0o640); os.replace(signed,output)
def release_info(apk):
    badging=subprocess.check_output(['aapt2','dump','badging',str(apk)],text=True)
    match=re.search(r"^package: name='net\.mariweb\.vpn' versionCode='([0-9]+)' versionName='([0-9A-Za-z._-]{1,40})'",badging,re.M)
    if not match: raise ValueError('Unexpected APK package or version')
    code,name=int(match[1]),match[2]
    size=Path(apk).stat().st_size
    if not 0<code<=2_100_000_000 or not 0<size<=MAX_APK: raise ValueError('Invalid APK release bounds')
    with open(apk,'rb') as f: digest=hashlib.file_digest(f,'sha256').hexdigest()
    return {'versionCode':code,'versionName':name,'size':size,'sha256':digest}

def publish_release(template,directory,user_id,key,keystore,alias):
    directory=Path(directory)
    latest=directory/f'android-{user_id}-latest.json'
    expected=release_info(template)
    if latest.exists() and json.loads(latest.read_text())['versionCode']>expected['versionCode']:
        raise ValueError('Android release rollback refused')
    with tempfile.TemporaryDirectory(dir=directory) as tmp:
        tmp=Path(tmp)
        apk=tmp/'release.apk'
        publish(template,apk,key,keystore,alias,user_id)
        info=release_info(apk)
        if (info['versionCode'],info['versionName'])!=(expected['versionCode'],expected['versionName']):
            raise ValueError('Unexpected personalized version')
        manifest=tmp/'latest.json'
        manifest.write_text(json.dumps(info,separators=(',',':'))+'\n')
        os.chown(manifest,-1,grp.getgrnam('www-data').gr_gid)
        os.chmod(manifest,0o640)
        # Keep previous version files: a download already using the previous
        # manifest remains valid if a newer release is published concurrently.
        current=tmp/'current.apk'
        os.link(apk,current)
        versioned=directory/f"android-{user_id}-{info['versionCode']}.apk"
        if versioned.exists():
            if release_info(versioned)!=info: raise ValueError('Existing version differs; increment versionCode')
        else: os.replace(apk,versioned)
        os.replace(current,directory/f'android-{user_id}.apk')
        os.replace(manifest,latest)

def main():
    p=argparse.ArgumentParser(); p.add_argument('--db',required=True); p.add_argument('--user',type=int,required=True); p.add_argument('--template',required=True); p.add_argument('--directory',required=True); p.add_argument('--keystore',required=True); p.add_argument('--alias',required=True); a=p.parse_args()
    with connect(a.db) as db:
        schema(db); row=db.execute('SELECT * FROM users WHERE id=? AND revoked IS NULL',(a.user,)).fetchone()
        if not row or not confirmed(db,row): raise SystemExit('User not confirmed deployed')
        publish_release(a.template,a.directory,a.user,row['vpn_uuid'],a.keystore,a.alias)
if __name__=='__main__': main()
