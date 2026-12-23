import unittest,tempfile
from pathlib import Path
from registry import connect,create
from stats import summarize
class Stats(unittest.TestCase):
 def test_isolation(self):
    with tempfile.TemporaryDirectory() as d:
        db=connect(Path(d)/'db');i,_=create(db,'a');j,_=create(db,'b')
        result=summarize(db,{'stat':[{'name':f'user>>>rouge-rv-{i}>>>traffic>>>uplink','value':'42'},{'name':'user>>>legacy>>>traffic>>>uplink','value':'999'}]})
        self.assertEqual(result[0]['traffic_since_core_start'],{'uplink':42});self.assertIsNone(result[1]['traffic_since_core_start'])
