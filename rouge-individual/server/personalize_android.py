"""Offline APK personalization; signer credentials never enter the web process."""
import argparse, json, os, re, subprocess, tempfile, uuid, zipfile, grp
from pathlib import Path
from registry import connect
from activation import schema, confirmed
ASSET='assets/managed-profile.json'
MARKER='assets/rouge-individual-v1.txt'
CAPABLE='assets/rouge-personal-capable-v1.txt'
def rewrite(source,target,key):
    key=str(uuid.UUID(key))
    if uuid.UUID(key).int==0: raise ValueError('Invalid personal UUID')
    with zipfile.ZipFile(source) as src, zipfile.ZipFile(target,'w') as dst:
        names=src.namelist()
        if len(names)!=len(set(names)) or names.count(ASSET)!=1 or MARKER in names: raise ValueError('Invalid template')
        if CAPABLE not in names or src.read(CAPABLE)!=b'1\n': raise ValueError('Template lacks personal profile support')
        profile=json.loads(src.read(ASSET))
        out=profile['outbounds']; v=[o for o in out if o['protocol']=='vless']
        if len(v)!=1: raise ValueError('Expected one VLESS outbound')
        servers=v[0]['settings']['vnext']
        if len(servers)!=1 or len(servers[0]['users'])!=1: raise ValueError('Ambiguous credential')
        servers[0]['users'][0]['id']=key
        for item in src.infolist():
            if re.fullmatch(r'META-INF/(MANIFEST\.MF|[^/]+\.(SF|RSA|DSA|EC))',item.filename,re.I): continue
            dst.writestr(item,json.dumps(profile,separators=(',',':')).encode() if item.filename==ASSET else src.read(item))
        dst.writestr(MARKER,b'1\n')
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
def publish(template,output,key,keystore,alias):
    key=str(uuid.UUID(key))
    output=Path(output); output.parent.mkdir(parents=True,exist_ok=True)
    expected=cert(template)
    with tempfile.TemporaryDirectory(dir=output.parent) as tmp:
        raw=Path(tmp)/'raw.apk'; aligned=Path(tmp)/'aligned.apk'; signed=Path(tmp)/'signed.apk'
        rewrite(template,raw,key)
        subprocess.run(['zipalign','-P','16','-f','4',str(raw),str(aligned)],check=True)
        subprocess.run(['apksigner','sign','--ks',str(keystore),'--ks-key-alias',alias,'--ks-pass','env:ROUGE_KS_PASS','--key-pass','env:ROUGE_KEY_PASS','--out',str(signed),str(aligned)],check=True)
        if cert(signed)!=expected: raise ValueError('Signing certificate changed')
        subprocess.run(['zipalign','-c','-P','16','4',str(signed)],check=True)
        with zipfile.ZipFile(signed) as z:
            if z.read(MARKER)!=b'1\n': raise ValueError('Invalid personal marker')
            proxies=[o for o in json.loads(z.read(ASSET))['outbounds'] if o['protocol']=='vless']
            if len(proxies)!=1 or proxies[0]['settings']['vnext'][0]['users'][0]['id']!=key: raise ValueError('Wrong credential')
        os.chown(signed,-1,grp.getgrnam('www-data').gr_gid)
        os.chmod(signed,0o640); os.replace(signed,output)
def main():
    p=argparse.ArgumentParser(); p.add_argument('--db',required=True); p.add_argument('--user',type=int,required=True); p.add_argument('--template',required=True); p.add_argument('--directory',required=True); p.add_argument('--keystore',required=True); p.add_argument('--alias',required=True); a=p.parse_args()
    with connect(a.db) as db:
        schema(db); row=db.execute('SELECT * FROM users WHERE id=? AND revoked IS NULL',(a.user,)).fetchone()
        if not row or not confirmed(db,row): raise SystemExit('User not confirmed deployed')
        publish(a.template,Path(a.directory)/f'android-{a.user}.apk',row['vpn_uuid'],a.keystore,a.alias)
if __name__=='__main__': main()
