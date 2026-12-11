"""Fixed output-byte sets; host files only, no native run or qualifying receipt."""
import copy,sys,tempfile,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
from prepare_si34_inner_inventory import pin
from si34_inner_admission import complete_output_pins
from run_si34_inner_capture import output_paths

class CaptureOutputClosure(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
  self.out=Path(self.tmp.name);self.paths=output_paths(self.out)
  for p in self.paths:p.write_text('explicit host bytes for '+p.name)
  self.rows=[pin(p)for p in self.paths]
 def test_exact_set_and_each_missing_or_duplicate_or_wrong_role(self):
  self.assertEqual(complete_output_pins(self.rows,self.paths),self.rows)
  for i in range(len(self.rows)):
   missing=self.rows[:i]+self.rows[i+1:]
   duplicate=copy.deepcopy(self.rows);duplicate[i]=duplicate[(i+1)%len(duplicate)]
   for rows in (missing,duplicate):
    with self.subTest(index=i),self.assertRaises(ValueError):complete_output_pins(rows,self.paths)
  foreign=self.out/'foreign';foreign.write_bytes(b'foreign')
  wrong=copy.deepcopy(self.rows);wrong[0]=pin(foreign)
  with self.assertRaises(ValueError):complete_output_pins(wrong,self.paths)
 def test_raw_output_byte_change_rejected(self):
  p=self.out/'trace.jsonl';p.write_text(p.read_text()+' ')
  with self.assertRaisesRegex(ValueError,'input pin differs'):complete_output_pins(self.rows,self.paths)
  with self.assertRaisesRegex(ValueError,'complete unique output'):complete_output_pins([],self.paths)

if __name__=='__main__':unittest.main()
