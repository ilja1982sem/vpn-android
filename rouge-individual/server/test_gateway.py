import tempfile, unittest
from pathlib import Path
from registry import connect, create, now
from gateway import authorize
from activation import schema
from test_deploy import fake_deploy
class GatewayTests(unittest.TestCase):
    def test_downloads(self):
        with tempfile.TemporaryDirectory() as d:
            db=connect(Path(d)/'db'); i,t=create(db,'Test'); j,u=create(db,'Other')
            self.assertIsNone(authorize(db,f'/install/{u}/android','GET'))
            schema(db)
            with db: db.execute('INSERT INTO deployed SELECT id,vpn_uuid FROM users')
            self.assertIsNone(authorize(db,f'/install/{u}/android','GET'))
            path=f'/install/{t}/windows'
            self.assertIsNone(authorize(db,path,'GET'))
            fake_deploy(db,Path(d)/'config.json')
            self.assertEqual(authorize(db,path,'HEAD')[0],'windows.exe')
            self.assertEqual(db.execute('select count(*) from events').fetchone()[0],0)
            self.assertEqual(authorize(db,path,'GET')[0],'windows.exe')
            self.assertEqual(authorize(db,f'/install/{u}/android','GET')[0],f'android-{j}.apk')
            self.assertIsNone(authorize(db,path+'/../','GET'))
            self.assertIsNone(authorize(db,path,'POST'))
            self.assertIsNone(authorize(db,'/install/'+'x'*43+'/windows','GET'))
            with db: db.execute('update users set revoked=? where id=?',(now(),i))
            self.assertIsNone(authorize(db,path,'GET'))
            self.assertIsNotNone(authorize(db,f'/install/{u}/android','GET'))
            self.assertEqual(db.execute('select count(*) from events').fetchone()[0],3)
if __name__=='__main__': unittest.main()
