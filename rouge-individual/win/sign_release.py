#!/usr/bin/env python3
"""Offline release signing. Never copy the private key to the web server."""
import argparse, base64, getpass, hashlib, json, pathlib
from cryptography.hazmat.primitives.serialization import load_pem_private_key
p=argparse.ArgumentParser();p.add_argument('installer',type=pathlib.Path);p.add_argument('code',type=int);p.add_argument('version');p.add_argument('key',type=pathlib.Path);p.add_argument('output',type=pathlib.Path);p.add_argument('--password-file',type=pathlib.Path);a=p.parse_args()
password=a.password_file.read_bytes().strip() if a.password_file else getpass.getpass('Signing key passphrase: ').encode()
key=load_pem_private_key(a.key.read_bytes(),password)
b=a.installer.read_bytes();m={'versionCode':a.code,'versionName':a.version,'size':len(b),'sha256':hashlib.sha256(b).hexdigest()}
msg=f"RougeVPN-Individual-Windows-v1\n{m['versionCode']}\n{m['versionName']}\n{m['size']}\n{m['sha256']}\n".encode();m['signature']=base64.b64encode(key.sign(msg)).decode();a.output.mkdir(parents=True,exist_ok=True)
(a.output/f'Rouge-VPN-Setup-{a.code}-x64.exe').write_bytes(b);(a.output/'latest.json').write_text(json.dumps(m,indent=2)+'\n')
