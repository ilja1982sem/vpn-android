import unittest, tempfile
from pathlib import Path
from registry import connect, create, lookup, now
from activation import activate
from test_deploy import fake_deploy

class Activation(unittest.TestCase):
    def test_lifecycle(self):
        with tempfile.TemporaryDirectory() as d:
            db=connect(Path(d)/'db'); i,t=create(db,'A'); j,s=create(db,'B')
            u=lookup(db,t)['vpn_uuid']; v=lookup(db,s)['vpn_uuid']
            self.assertIsNone(activate(db,t,'windows'))
            fake_deploy(db,Path(d)/'config.json')
            self.assertEqual(activate(db,t,'windows')['uuid'],u)
            self.assertIsNone(activate(db,s,'android'))
            self.assertIsNone(activate(db,t,'other'))
            with db: db.execute('UPDATE users SET revoked=? WHERE id=?',(now(),i))
            self.assertIsNone(activate(db,t,'windows'))
            self.assertEqual(activate(db,s,'windows')['uuid'],v)
            db.close()

if __name__=='__main__': unittest.main()
