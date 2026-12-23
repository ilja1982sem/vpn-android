import json, tempfile, unittest, uuid, zipfile
from pathlib import Path
from personalize_android import rewrite, ASSET
class Personalization(unittest.TestCase):
    def test_independent_profiles(self):
        with tempfile.TemporaryDirectory() as d:
            d=Path(d); template=d/'template.apk'; legacy=str(uuid.uuid4()); a,b=str(uuid.uuid4()),str(uuid.uuid4())
            p={'outbounds':[{'protocol':'vless','settings':{'vnext':[{'users':[{'id':legacy}]}]}}]}
            with zipfile.ZipFile(template,'w') as z:
                z.writestr(ASSET,json.dumps(p)); z.writestr('assets/rouge-release-url.txt','unchanged'); z.writestr('classes.dex',b'code'); z.writestr('META-INF/OLD.RSA',b'old')
            for i,key in enumerate((a,b)):
                target=d/f'{i}.apk'; rewrite(template,target,key)
                with zipfile.ZipFile(target) as z:
                    self.assertEqual(json.loads(z.read(ASSET))['outbounds'][0]['settings']['vnext'][0]['users'][0]['id'],key)
                    self.assertEqual(z.read('assets/rouge-release-url.txt'),b'unchanged'); self.assertEqual(z.read('classes.dex'),b'code'); self.assertNotIn('META-INF/OLD.RSA',z.namelist())
            with zipfile.ZipFile(template) as z: self.assertEqual(json.loads(z.read(ASSET)),p)
