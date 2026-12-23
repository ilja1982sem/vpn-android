import tempfile, unittest, json, uuid
from pathlib import Path
from registry import connect, create, now
from deploy import apply
class Deploy(unittest.TestCase):
 def test_apply_and_rollback(self):
    with tempfile.TemporaryDirectory() as d:
        p=Path(d)/'config.json'; legacy={'id':str(uuid.uuid4())}; p.write_text(json.dumps({'inbounds':[{'tag':'vpn','protocol':'vless','settings':{'clients':[legacy]}}]})); db=connect(Path(d)/'db'); i,_=create(db,'one'); j,_=create(db,'two'); calls=[]
        apply(db,p,'vpn',lambda p: json.loads(p.read_text()),lambda: calls.append(1)); self.assertEqual(db.execute('select count(*) from deployed').fetchone()[0],2); old=p.read_bytes()
        with db: db.execute('update users set revoked=? where id=?',(now(),i))
        def fail_once():
            calls.append(1)
            if len(calls)==2: raise RuntimeError('restart failed')
        with self.assertRaises(RuntimeError): apply(db,p,'vpn',lambda p: None,fail_once)
        self.assertEqual(p.read_bytes(),old); self.assertEqual(db.execute('select count(*) from deployed').fetchone()[0],2)
        apply(db,p,'vpn',lambda p: None,lambda: None); self.assertEqual(db.execute('select user_id from deployed').fetchone()[0],j); self.assertEqual(json.loads(p.read_text())['inbounds'][0]['settings']['clients'][0],legacy)
