"""Build the current static deployment profile without exposing it in Git or logs."""
import base64,hashlib,json,os,pathlib,secrets,subprocess,sys,uuid
def main():
    root=pathlib.Path(os.environ['RUNNER_TEMP'])
    data=json.loads((root/'release-input.json').read_text())
    uid=str(uuid.UUID(data['uuid']))
    password=data['archive_password']
    assert len(password)>=24 and password.isascii() and all(c.isalnum() or c in '-_' for c in password)
    print('::add-mask::'+uid,flush=True)
    print('::add-mask::'+password,flush=True)
    profile={'inbounds':[{'tag':'socks','listen':'127.0.0.1','port':10808,'protocol':'socks','settings':{'auth':'noauth','udp':True}}],'outbounds':[{'protocol':'vless','tag':'proxy','settings':{'vnext':[{'address':'5.10.223.24','port':443,'users':[{'id':uid,'encryption':'none'}]}]},'streamSettings':{'network':'xhttp','security':'tls','tlsSettings':{'serverName':'5.10.223.24','alpn':['h2']},'xhttpSettings':{'path':'/vpn/','mode':'packet-up'}}}],'routing':{'rules':[]}}
    assets=pathlib.Path('V2rayNG/app/src/main/assets')
    (assets/'managed-profile.json').write_text(json.dumps(profile))
    (assets/'managed-update-url.txt').unlink(missing_ok=True)
    channel=hashlib.sha256(('rouge-release-v1:'+uid).encode()).hexdigest()
    (assets/'rouge-release-url.txt').write_text('https://5.10.223.24:8443/rouge/'+channel+'/latest.json')
    previous=json.loads(os.environ.get('PILOT_BUILD_INPUT') or '{}')
    key=root/'pilot.jks'
    if previous.get('keystore_base64'):
        key_password=previous['keystore_password']
        assert len(key_password)>=16 and key_password.isascii() and key_password.isalnum()
        key.write_bytes(base64.b64decode(previous['keystore_base64'],validate=True))
        print('Existing signing key reused')
    else:
        key_password=secrets.token_hex(24)
        subprocess.run(['keytool','-genkeypair','-keystore',str(key),'-storetype','PKCS12','-storepass',key_password,'-keypass',key_password,'-alias','pilot','-keyalg','RSA','-keysize','3072','-validity','10000','-dname','CN=Cloud VPN Pilot'],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        print('New pilot signing key generated; retain for upgrades')
    print('::add-mask::'+key_password,flush=True)
    with open(os.environ['GITHUB_ENV'],'a') as f:
        f.write('PILOT_KEY_PASSWORD='+key_password+'\n')
        f.write('PILOT_ARCHIVE_PASSWORD='+password+'\n')
    print('Static deployment profile provisioned')
if __name__=='__main__':
    try: main()
    except Exception as e:
        print('Release provisioning failed: '+type(e).__name__,file=sys.stderr)
        sys.exit(1)
