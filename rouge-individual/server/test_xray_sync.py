import unittest, copy, uuid
from xray_sync import ADOPT_TAG, candidate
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
 def test_multiple_legacy_clients_survive_personal_activation_and_revocation(self):
    clients=self.cfg['inbounds'][0]['settings']['clients']
    clients.extend([{'id':str(uuid.uuid4()),'flow':'xtls-rprx-vision','level':2},
                    {'id':'old-custom-id','email':'shared'}])
    legacy=copy.deepcopy(clients)
    other={'tag':'other','protocol':'vless','settings':{'clients':[{'id':str(uuid.uuid4())}]}}
    self.cfg['inbounds'].append(other)
    a=candidate(self.cfg,self.rows,'vpn')
    self.assertEqual(a['inbounds'][0]['settings']['clients'][:len(legacy)],legacy)
    for row in self.rows: row['revoked']='now'
    b=candidate(a,self.rows,'vpn')
    self.assertEqual(b['inbounds'][0]['settings']['clients'],legacy)
    self.assertEqual(b['inbounds'][1],other)
    self.assertEqual(self.cfg['inbounds'][0]['settings']['clients'],legacy)
 def test_case_insensitive_uuid_collision(self):
    self.legacy['id']='ABCDEF12-3456-4789-ABCD-EF1234567890'
    self.rows[0]['vpn_uuid']=self.legacy['id'].lower()
    self.assertRaises(ValueError,candidate,self.cfg,self.rows,'vpn')
 def test_explicit_legacy_adoption_preserves_original_and_clients(self):
     target=self.cfg['inbounds'][0]
     del target['tag']
     target['port']=443
     original=copy.deepcopy(self.cfg)
     with self.assertRaises(ValueError):
         candidate(self.cfg,self.rows,ADOPT_TAG)
     adopted=candidate(self.cfg,self.rows,ADOPT_TAG,adopt_untagged=True)
     self.assertEqual(self.cfg,original)
     self.assertEqual(adopted['inbounds'][0]['tag'],ADOPT_TAG)
     self.assertEqual(adopted['inbounds'][0]['settings']['clients'][0],self.legacy)
     self.assertEqual(candidate(adopted,self.rows,ADOPT_TAG,adopt_untagged=True),adopted)
     self.rows[0]['revoked']='now'
     revoked=candidate(adopted,self.rows,ADOPT_TAG)
     self.assertEqual(revoked['inbounds'][0]['settings']['clients'],
                      [self.legacy,{'id':self.rows[1]['vpn_uuid'],'email':'rouge-rv-2','level':0}])
 def test_legacy_adoption_refuses_ambiguous_named_or_conflicting_listener(self):
     target=self.cfg['inbounds'][0]
     target['port']=443
     with self.assertRaises(ValueError):
         candidate(self.cfg,self.rows,ADOPT_TAG,adopt_untagged=True)
     del target['tag']
     for field in ('inbounds','outbounds'):
         config=copy.deepcopy(self.cfg)
         config.setdefault(field,[]).append({'tag':ADOPT_TAG,'protocol':'freedom'})
         with self.assertRaises(ValueError):
             candidate(config,self.rows,ADOPT_TAG,adopt_untagged=True)
     config=copy.deepcopy(self.cfg)
     config['inbounds'].append(copy.deepcopy(target))
     with self.assertRaises(ValueError):
         candidate(config,self.rows,ADOPT_TAG,adopt_untagged=True)
     target['port']=8443
     with self.assertRaises(ValueError):
         candidate(self.cfg,self.rows,ADOPT_TAG,adopt_untagged=True)
if __name__=='__main__': unittest.main()
