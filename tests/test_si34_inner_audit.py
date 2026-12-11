"""Replay actual pinned-model readonly audit, then corrupt its completion proof."""
import copy,json,os,struct,sys,tempfile,unittest
from unittest.mock import patch
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
from si34_inner_audit import audit,safe_host,fixed_environment
BASE=Path(__file__).resolve().parents[2]/'recovery/promotion-r5-forensic/native'

@unittest.skipUnless((BASE/'nand.jsonl').exists(),'actual native readonly fixture required')
class ActualAudit(unittest.TestCase):
 def setUp(self):
  self.rows=[json.loads(x)for x in (BASE/'nand.jsonl').read_text().splitlines()]
  self.delta=(BASE/'nand.delta').read_bytes()
 def run_rows(self,rows,delta=None):
  with tempfile.TemporaryDirectory()as temp:
   a=Path(temp)/'audit.jsonl';d=Path(temp)/'delta'
   a.write_text(''.join(json.dumps(x)+'\n'for x in rows));d.write_bytes(self.delta if delta is None else delta)
   return audit(a,d)
 def test_actual_complete_readonly_and_24_byte_delta(self):
  result=self.run_rows(self.rows);self.assertEqual(result['delta_bytes'],24);self.assertTrue(result['lifecycle_sequence_complete'])
 def test_short_unknown_committed_and_missing_summary_rejected(self):
  variants=[self.rows[:1]+self.rows[-1:],[*self.rows[:-1],{'kind':'unknown-event'},self.rows[-1]],
   [*self.rows[:-1],{'kind':'mutation-committed','seq':4},self.rows[-1]],
   [r for r in self.rows if r['kind']!='summary']]
  for rows in variants:
   with self.subTest(kinds=[r['kind']for r in rows]),self.assertRaises(ValueError):self.run_rows(rows)
 def test_mutating_commands_attempt_counts_sequence_and_duplicate_footer(self):
  for field,value in [('seq',19),('program_attempts',1),('erase_attempts',1),('dirty_blocks',1)]:
   rows=copy.deepcopy(self.rows);next(r for r in rows if r['kind']=='summary')[field]=value
   with self.subTest(field=field),self.assertRaises(ValueError):self.run_rows(rows)
  rows=copy.deepcopy(self.rows);next(r for r in rows if r['kind']=='summary')['commands']['80']=1
  with self.assertRaises(ValueError):self.run_rows(rows)
  rows=copy.deepcopy(self.rows);next(r for r in rows if r['kind']=='nand-command')['value']=128
  with self.assertRaises(ValueError):self.run_rows(rows)
  with self.assertRaises(ValueError):self.run_rows(self.rows+[self.rows[-1]])
 def test_inherited_loader_injection_and_optimization_rejected(self):
  for key in ('LD_PRELOAD','LD_AUDIT','LD_LIBRARY_PATH','PYTHONOPTIMIZE','PYTHONSTARTUP'):
   with self.subTest(key=key),patch.dict(os.environ,{key:'unsafe'}),self.assertRaises(ValueError):safe_host()
  self.assertFalse(any(k in fixed_environment()for k in ('LD_PRELOAD','LD_AUDIT','PYTHONOPTIMIZE')))
 def test_empty_wrong_geometry_nonzero_blocks_and_trailing_delta(self):
  variants=[b'',self.delta+b'X',b'PNDELTA1'+struct.pack('<4I',2048,65536,6,0),
   b'PNDELTA1'+struct.pack('<4I',2112,65536,6,1)]
  for data in variants:
   with self.subTest(delta=data.hex()),self.assertRaises(ValueError):self.run_rows(self.rows,data)

if __name__=='__main__':unittest.main()
