import unittest,tempfile
from pathlib import Path
from registry import connect,create,lookup,record,now
class RegistryTests(unittest.TestCase):
 def test_lifecycle(self):
  with tempfile.TemporaryDirectory() as d:
   db=connect(Path(d)/'db'); i,t=create(db,'Test'); j,v=create(db,'Other')
   self.assertNotEqual(t,v);self.assertNotEqual(lookup(db,t)['vpn_uuid'],lookup(db,v)['vpn_uuid'])
   self.assertTrue(record(db,t,'windows','download_request'));self.assertFalse(record(db,'bad','windows','activation'))
   self.assertIsNone(db.execute('SELECT id FROM users WHERE token_hash=?',(t,)).fetchone())
   with db: db.execute('UPDATE users SET revoked=? WHERE id=?',(now(),i))
   self.assertIsNone(lookup(db,t));self.assertFalse(record(db,t,'android','activation'));self.assertIsNotNone(lookup(db,v))
if __name__=='__main__': unittest.main()
