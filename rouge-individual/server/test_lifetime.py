import unittest,tempfile
from pathlib import Path
from registry import connect,create
from stats import accumulate
class Lifetime(unittest.TestCase):
 def test_deltas_restart_and_missing(self):
    with tempfile.TemporaryDirectory() as d:
        db=connect(Path(d)/'db'); i,_=create(db,'a')
        def sample(n,g):
            return accumulate(db,{'stat':[{'name':f'user>>>rouge-rv-{i}>>>traffic>>>uplink','value':n}]},g)[0]['observed_lifetime_bytes']['uplink']
        self.assertEqual(sample(10,'a'),10)
        self.assertEqual(sample(10,'a'),10)
        self.assertEqual(sample(15,'a'),15)
        self.assertEqual(sample(3,'b'),18)
        self.assertEqual(accumulate(db,{'stat':[]},'b')[0]['observed_lifetime_bytes']['uplink'],18)
        self.assertEqual(sample(5,'b'),20)
        db.close()
