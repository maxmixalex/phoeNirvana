"""Real historical artifact/coverage control; modified event controls are host-only."""
import copy,gzip,json,re,sys,tempfile,unittest
from pathlib import Path
W=Path('/path/to/private-workspace')
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
import si34_diagnostic_coprocessor as c
from si34_launcher_handoff.live_model_profile import cp15_coverage

class Warnings(unittest.TestCase):
 @classmethod
 def setUpClass(cls):
  cls.build=json.loads((W/'builds/integrated-standard-r6/launcher/BUILD.json').read_text())
  plan=json.loads((W/'runs/integrated-standard-r6/relaunch-r2/segment/PLAN.json').read_text());cls.profile=plan['model_transition']
  cls.log=(W/'runs/integrated-standard-r6/relaunch-r2/segment/model.log').read_text()
  with gzip.open(W/'runs/integrated-standard-r6/relaunch-r2/segment/nand.jsonl.gz','rt')as f:cls.events=[json.loads(line)for line in f]
  cls.coverage=cp15_coverage(cls.events);assert cls.coverage['passed']
 def observe(self,log=None,events=None,build=None,coverage=None):
  return c.observe_warnings(self.log if log is None else log,self.events if events is None else events,
        self.build if build is None else build,self.profile,cp15_coverage(self.events if events is None else events)if coverage is None else coverage)
 def test_actual_old_production_three_warnings(self):
  v=self.observe();self.assertEqual(len(v['lines']),3);self.assertFalse(v['physical_CP15_behavior_verified']);self.assertFalse(v['byte_contract']['changed_relocation_accepted'])
 def test_no_warning_no_matching_sites(self):
  rows=copy.deepcopy([r for r in self.events if not(r.get('kind')=='cp15-write-site'and r.get('insn')in {p[1]for p in c.SITES})])
  next(r for r in rows if r.get('kind')=='cp15-run-coverage')['observed_hooks']-=3
  self.assertEqual(self.observe(log='',events=rows)['lines'],[])
 def test_each_missing_line_rejected(self):
  lines=[l for l in self.log.splitlines()if 'Unknown coprocessor'in l]
  for line in lines:
   with self.subTest(line=line),self.assertRaises(ValueError):self.observe(log=self.log.replace(line,''))
 def test_each_missing_site_rejected(self):
  for pc,insn in c.SITES:
   rows=[r for r in self.events if not(r.get('kind')=='cp15-write-site'and r.get('pc_raw')==pc and r.get('insn')==insn)]
   with self.subTest(pc=pc),self.assertRaises(ValueError):self.observe(events=rows)
 def test_unknown_mrc_or_warning_syntax_rejected(self):
  for text in ['Warning (114bd910): Unknown coprocessor instruction MRC EE170F16','Warning (114bd910): Unknown coprocessor instruction MCR EE070F16 extra','Unknown coprocessor instruction MCR EE070F16']:
   with self.subTest(text=text),self.assertRaises(ValueError):self.observe(log=self.log+'\n'+text)
 def test_extra_unknown_audit_without_log_rejected(self):
  with self.assertRaises(ValueError):self.observe(events=self.events+[dict(kind='cp15-write-site',pc_raw=0x114bd914,insn=0xee0b0f10,value=0,count=1)])
 def test_relocated_pc_rejected_even_matching_log(self):
  rows=copy.deepcopy(self.events)
  for r in rows:
   if r.get('kind')=='cp15-write-site'and r.get('pc_raw')==0x114bd910:r['pc_raw']+=4
  with self.assertRaises(ValueError):self.observe(log=self.log.replace('(114bd910)','(114bd914)'),events=rows)
 def test_count_value_bool_rejected(self):
  for field,value in [('count',2),('count',True),('value',1),('value',False),('pc_raw',True)]:
   rows=copy.deepcopy(self.events);r=next(r for r in rows if r.get('kind')=='cp15-write-site'and r.get('insn')==0xee070f16);r[field]=value
   with self.subTest(field=field,value=value),self.assertRaises(ValueError):self.observe(events=rows)
 def test_repeat_warning_rejected(self):
  line=next(l for l in self.log.splitlines()if 'Unknown coprocessor'in l)
  with self.assertRaises(ValueError):self.observe(log=self.log+'\n'+line)
 def test_companion_required(self):
  rows=[r for r in self.events if not(r.get('kind')=='cp15-write-site'and r.get('pc_raw')==0x114bd90c)]
  with self.assertRaises(ValueError):self.observe(events=rows)
 def test_coverage_failure_rejected(self):
  with self.assertRaises(ValueError):self.observe(coverage=dict(self.coverage,passed=False))
 def test_source_pin_and_artifact_role_rejected(self):
  b=copy.deepcopy(self.build);next(v for v in b['sources'].values()if Path(v['path']).name=='compressed_enter.S')['sha256']='0'*64
  with self.assertRaises(ValueError):self.observe(build=b)
  b=copy.deepcopy(self.build);b['artifacts'].append(next(x for x in b['artifacts']if Path(x['path']).name=='launcher.bin'))
  with self.assertRaises(ValueError):self.observe(build=b)

 def test_model_default_switch_masks_match_frozen_code(self):
  root=Path(self.profile['model_build']['path']).parent/'core-usb-pmu-pl022-v2'
  source=(root/'coproc.cpp').read_text().split('void do_cp15_mcr(uint32_t insn)',1)[1].split('void do_cp15_instruction',1)[0]
  self.assertEqual({int(x,16)for x in re.findall(r'case (0x[0-9A-Fa-f]+):',source)},c.SUPPORTED_MCR_MASKS)
 def test_changed_bin_and_elf_bytes_with_new_pins_rejected(self):
  for name in ('launcher.bin','launcher.elf','compressed-sram.bin','compressed-sram.elf'):
   with self.subTest(name=name),tempfile.TemporaryDirectory()as d:
    b=copy.deepcopy(self.build);row=next(r for r in b['artifacts']if Path(r['path']).name==name)
    raw=bytearray(Path(row['path']).read_bytes());needle=c.ALIAS_BYTES if name.startswith('launcher')else c.SRAM_BYTES
    offset=raw.find(needle);self.assertGreaterEqual(offset,0);raw[offset+4]^=1
    p=Path(d)/name;p.write_bytes(raw);row.update(c.pin(p))
    with self.assertRaises(ValueError):self.observe(build=b)
 def test_stale_coverage_object_rejected(self):
  with self.assertRaises(ValueError):self.observe(coverage=dict(self.coverage,observed_hooks=self.coverage['observed_hooks']+1))

if __name__=='__main__':unittest.main()
