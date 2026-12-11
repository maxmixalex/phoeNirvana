import collections,copy,gzip,importlib.util,json,os,unittest
from pathlib import Path
P=Path(__file__).resolve().parents[1]/'tools/collect_si34_chain_metrics.py';s=importlib.util.spec_from_file_location('metrics',P);M=importlib.util.module_from_spec(s);s.loader.exec_module(M)
BASE=Path(os.environ.get('SI34_METRICS_AUDIT','/path/to/private-workspace/runs/integrated-standard-r6/installed-standard-boot-r1/segment/nand.jsonl.gz'))
@unittest.skipUnless(BASE.is_file(),'set SI34_METRICS_AUDIT to the preserved r6 boot-r1 NAND audit')
class AuditGuards(unittest.TestCase):
 @classmethod
 def setUpClass(c):
  with gzip.open(BASE,'rt')as f:c.events=[json.loads(x)for x in f]
 def test_actual_complete_counts(self):
  r=M.audit(self.events);self.assertEqual(r['commits'],15501);self.assertEqual(r['operations']['program']['count'],15376);self.assertEqual(r['operations']['erase']['count'],125)
 def test_missing_commit_rejects(self):
  e=copy.deepcopy(self.events);del e[next(i for i,x in enumerate(e)if x['kind']=='mutation-committed')]
  with self.assertRaises(ValueError):M.audit(e)
 def test_wrong_committed_row_rejects(self):
  e=copy.deepcopy(self.events);next(x for x in e if x['kind']=='mutation-committed')['row']+=1
  with self.assertRaises(ValueError):M.audit(e)
 def test_overflow_or_missing_coverage_rejects(self):
  for omit in (False,True):
   e=copy.deepcopy(self.events)
   if omit:e=[x for x in e if x['kind']!='audit-coverage']
   else:next(x for x in e if x['kind']=='audit-coverage')['overflow']=True
   with self.assertRaises(ValueError):M.audit(e)
 def test_unmatched_terminal_intent_rejects(self):
  e=copy.deepcopy(self.events);e.append(copy.deepcopy(next(x for x in e if x['kind']=='mutation-intent')))
  with self.assertRaises(ValueError):M.audit(e)
 def test_missing_export_rejects(self):
  e=[x for x in self.events if x['kind']!='delta-export-complete']
  with self.assertRaises(ValueError):M.audit(e)
if __name__=='__main__':unittest.main(verbosity=2)
