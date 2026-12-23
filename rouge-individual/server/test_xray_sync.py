import unittest, copy, uuid
from xray_sync import candidate
class Sync(unittest.TestCase):
 def setUp(self):
    self.legacy={'id':str(uuid.uuid4()),'email':'legacy','level':1}
    self.cfg={'inbounds':[{'tag':'vpn','protocol':'vless','settings':{'clients':[self.legacy]}}], 'routing':{'rules':[]}}
    self.rows=[{'id':i,'vpn_uuid':str(uuid.uuid4()),'revoked':None} for i in (1,2)]
 def test_add_revoke_idempotent(self):
    original=copy.deepcopy(self.cfg); a=candidate(self.cfg,self.rows,'vpn'); self.assertEqual(self.cfg,original)
    self.assertEqual(a,candidate(a,self.rows,'vpn')); self.rows[0]['revoked']='now'; b=candidate(a,self.rows,'vpn'); self.assertEqual(b['inbounds'][0]['settings']['clients'],[self.legacy,{'id':self.rows[1]['vpn_uuid'],'email':'rouge-rv-2','level':0}]);self.assertEqual(b['routing']['rules'][0]['outboundTag'],'rouge-stats-api'); self.assertTrue(b['policy']['levels']['0']['statsUserUplink']); self.assertEqual(b['inbounds'][1]['listen'],'127.0.0.1')
 def test_collision(self):
    self.rows[0]['vpn_uuid']=self.legacy['id'];self.assertRaises(ValueError,candidate,self.cfg,self.rows,'vpn')
 def test_wrong_tag(self): self.assertRaises(ValueError,candidate,self.cfg,self.rows,'other')
 def test_unknown_owner(self):
    self.cfg['inbounds'][0]['settings']['clients'].append({'id':str(uuid.uuid4()),'email':'rouge-rv-99'});self.assertRaises(ValueError,candidate,self.cfg,self.rows,'vpn')
if __name__=='__main__': unittest.main()
