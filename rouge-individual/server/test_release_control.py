import base64
import hashlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
import release_control as rc
from release_control import apply_nginx_include

class ReleaseControlTests(unittest.TestCase):
    def test_insert_only_into_existing_https_server(self):
        old=b'server {\n listen 8443 ssl;\n location /legacy/ { root /var/www/legacy; }\n}\n'
        new=apply_nginx_include(old)
        self.assertIn(b'include /etc/nginx/rouge-individual-locations.conf;',new)
        self.assertEqual(new.replace(b'\n include /etc/nginx/rouge-individual-locations.conf;',b''),old)
    def test_refuse_ambiguous_or_existing_locations(self):
        for old in (b'server { listen 80; }',b'listen 8443 ssl;\nlisten 8443 ssl;\n',
                    b'listen 8443 ssl;\ninclude rouge-individual-locations.conf;\n'):
            with self.subTest(old=old),self.assertRaises(RuntimeError): apply_nginx_include(old)

    def test_windows_upload_preserves_version_and_signs_manifest(self):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        with tempfile.TemporaryDirectory() as work:
            base=Path(work)
            signing=base/'signing'
            signing.mkdir()
            key=Ed25519PrivateKey.generate()
            password=b'test-only-password'
            (signing/'windows.pass').write_bytes(password)
            (signing/'windows.pem').write_bytes(key.private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                serialization.BestAvailableEncryption(password)))
            (signing/'windows.channel').write_text('b'*64)
            version={'versionCode':308,'versionName':'0.3.8'}
            with patch.object(rc,'BASE',base), patch.object(rc,'SIGN',signing):
                public=rc.public()
                installer=b'MZ'+b' '.join(v.encode() for v in public.values())+rc.PLACEHOLDER.encode()
                upload=json.dumps(version).encode()+b'\n'+installer
                with patch.object(rc.sys,'stdin',SimpleNamespace(buffer=io.BytesIO(upload))):
                    rc.receive('windows')
                self.assertEqual(json.loads((base/'windows-version.json').read_text()),version)
                self.assertEqual((base/'windows.exe').read_bytes(),installer)
                output=base/'release'
                rc.windows_release(output)
                target=output/'windows-updates'/public['windowsChannel']
                manifest=json.loads((target/'latest.json').read_text())
                self.assertEqual(manifest['versionCode'],308)
                self.assertEqual(manifest['versionName'],'0.3.8')
                self.assertEqual(manifest['size'],len(installer))
                self.assertEqual(manifest['sha256'],hashlib.sha256(installer).hexdigest())
                self.assertEqual((target/'Rouge-VPN-Setup-308-x64.exe').read_bytes(),installer)
                message=f"RougeVPN-Individual-Windows-v1\n308\n0.3.8\n{len(installer)}\n{manifest['sha256']}\n".encode()
                key.public_key().verify(base64.b64decode(manifest['signature']),message)
