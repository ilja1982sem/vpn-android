import json, tempfile, unittest, uuid, zipfile
from pathlib import Path
from personalize_android import rewrite, ASSET, MARKER, CAPABLE, verified_signer_digest, UPDATE_ASSET, update_url

class Personalization(unittest.TestCase):
    def template(self, path, capable=True):
        legacy=str(uuid.uuid4())
        p={'outbounds':[{'protocol':'vless','settings':{'vnext':[{'users':[{'id':legacy}]}]}}]}
        with zipfile.ZipFile(path,'w') as z:
            z.writestr(ASSET,json.dumps(p))
            if capable: z.writestr(CAPABLE,b'1\n')
            z.writestr('assets/rouge-release-url.txt','unchanged')
            z.writestr('classes.dex',b'code')
            z.writestr('META-INF/OLD.RSA',b'old')
        return p

    def test_independent_profiles(self):
        with tempfile.TemporaryDirectory() as d:
            d=Path(d); template=d/'template.apk'; p=self.template(template)
            for i,key in enumerate((str(uuid.uuid4()),str(uuid.uuid4()))):
                target=d/f'{i}.apk'; rewrite(template,target,key,i+1)
                with zipfile.ZipFile(target) as z:
                    self.assertEqual(json.loads(z.read(ASSET))['outbounds'][0]['settings']['vnext'][0]['users'][0]['id'],key)
                    self.assertEqual(z.read(MARKER),b'1\n')
                    self.assertNotIn('assets/rouge-release-url.txt',z.namelist())
                    self.assertEqual(z.read(UPDATE_ASSET).decode().strip(),update_url(i+1,key))
                    self.assertEqual(z.read('classes.dex'),b'code')
                    self.assertNotIn('META-INF/OLD.RSA',z.namelist())
            with zipfile.ZipFile(template) as z:
                self.assertEqual(json.loads(z.read(ASSET)),p)
                self.assertNotIn(MARKER,z.namelist())

    def test_reject_incompatible_or_already_personal_template(self):
        with tempfile.TemporaryDirectory() as d:
            d=Path(d); template=d/'template.apk'; target=d/'personal.apk'; key=str(uuid.uuid4())
            self.template(template,capable=False)
            with self.assertRaises(ValueError): rewrite(template,target,key)
            self.template(template)
            rewrite(template,target,key)
            with self.assertRaises(ValueError): rewrite(target,d/'second.apk',str(uuid.uuid4()))

    def test_reject_zero_uuid(self):
        with tempfile.TemporaryDirectory() as d:
            d=Path(d); template=d/'template.apk'; self.template(template)
            with self.assertRaises(ValueError): rewrite(template,d/'personal.apk',str(uuid.UUID(int=0)))


    def test_verified_certificate_formats(self):
        a,b='a'*64,'b'*64
        old=f'Signer #1 certificate SHA-256 digest: {a}'
        new=f'V2 Signer: certificate SHA-256 digest: {a}\nV3.0 Signer: certificate SHA-256 digest: {a.upper()}'
        stamp=f'Source Stamp Signer certificate SHA-256 digest: {b}'
        self.assertEqual(verified_signer_digest(old),a)
        self.assertEqual(verified_signer_digest(new+'\n'+stamp),a)
        for ambiguous in ('',stamp,old+'\n'+f'Signer #2 certificate SHA-256 digest: {b}',
                          new+'\n'+f'V3.1 Signer: certificate SHA-256 digest: {b}',
                          f'Signer (minSdkVersion=24, maxSdkVersion=32) certificate SHA-256 digest: {b}',
                          'Signer #1 certificate SHA-256 digest: abcd'):
            with self.subTest(output=ambiguous), self.assertRaises(ValueError):
                verified_signer_digest(ambiguous)
