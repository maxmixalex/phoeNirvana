"""Exact new F0 module/reader host controls; never execute ARM or snapshots."""
import copy,json,struct,sys,tempfile,unittest,zlib
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tools'))
from build_si34_cm_power_adapter import load_module,interrupt_resume,wake_query
from observe_si34_cm_adapter_lifecycle import state_bytes,decode_state,bind_state_module,final_phase
from si34_usb_cable_profile import pin
from test_si34_cm_power_state import fixture,word

class NativeUnwind(unittest.TestCase):
 @classmethod
 def setUpClass(cls):
  cls.path=ROOT/'evidence/si34-cm-power-functional/20261210/source97-r5/MODULE.json'
  cls.module,cls.blob,cls.symbols=load_module(cls.path)
 def raw(self,phase,g=0,c=0,error=0):
  words=list(struct.unpack('<34I',fixture(136,phase,g,c)))
  words[27]=error&0xffffffff
  if g or error or phase in (6,7):
   payload=[g,*words[20:26],*words[32:34]]
   words[26]=zlib.crc32(struct.pack('<9I',*payload))
  return struct.pack('<34I',*words)
 def test_actual_module_uses_F0_and_preserves_F4(self):
  m=self.module;s=self.symbols
  self.assertEqual((m['used_bytes'],m['module_bytes'],m['state_bytes']),(8160,8192,136))
  self.assertEqual(s['pn_cm_power_native_unwind'],s['pn_cm_power_resume_devices'])
  for name in ('pn_cm_power_borrow','pn_cm_adapter_prepare','pn_cm_adapter_resume_irqs'):self.assertTrue(s[name]&1)
  addresses=[p['address'] for p in m['patches']]
  self.assertIn(0x101075f0,addresses);self.assertNotIn(0x101075f4,addresses)
  self.assertEqual(m['interrupt_resume']['exact_entry_LR'],0x101075f4)
  self.assertEqual(m['interrupt_resume']['stack_guard_bytes'],240)
  self.assertEqual(m['interrupt_resume']['stack_call_chain_max_bytes'],228)
  self.assertEqual(m['wake_query']['native_early_rejection_error'],-14)
 def test_legacy_schema3_and_initial_schema4_remain_distinct(self):
  old=json.loads((ROOT/'evidence/si34-cm-power-functional/20261210/modern-adapter-r4/MODULE.json').read_text())
  self.assertEqual(state_bytes(old),136)
  self.assertEqual(old['interrupt_resume']['hook'],0x101075f4)
  first=ROOT.parent/'power-r5-evidence/production-r1/cm-power.json'
  initial,_,_=load_module(first)
  self.assertEqual(state_bytes(initial),136)
  self.assertEqual(initial['interrupt_resume']['hook'],0x101075f4)
  self.assertNotIn('native_early_rejection_error',initial['wake_query'])
  with self.assertRaises(AssertionError):decode_state(self.raw(6,error=-14),initial)
 def test_new_contract_field_or_ISA_mismatch_rejects(self):
  variants=[]
  for field,value in [('hook',0x101075f4),('exact_entry_LR',0x101075f8),('stack_guard_bytes',232),('stack_call_chain_max_bytes',224),('arbitrary_TCB_corruption_recovery',True)]:
   m=copy.deepcopy(self.module);m['interrupt_resume'][field]=value;variants.append(m)
  for field,value in [('native_early_rejection_error',-1),('native_early_rejection_return',0),('native_early_rejection_hook',0x101075f4)]:
   m=copy.deepcopy(self.module);m['wake_query'][field]=value;variants.append(m)
  for symbol in ('pn_cm_adapter_prepare','pn_cm_adapter_resume_irqs'):
   m=copy.deepcopy(self.module);m['symbols'][symbol]&=~1;variants.append(m)
  m=copy.deepcopy(self.module);del m['symbols']['pn_cm_power_native_unwind'];variants.append(m)
  for m in variants:
   with self.subTest(m=m.get('interrupt_resume')),self.assertRaises(AssertionError):state_bytes(m)
   with tempfile.TemporaryDirectory(prefix='power-unwind-host-') as td:
    p=Path(td)/'MODULE.json';p.write_text(json.dumps(m))
    with self.assertRaises(ValueError):load_module(p)
 def test_runtime_binding_includes_whole_wake_contract(self):
  m=self.module
  row=dict(id='native-cm-power-adapter-v1',manifest=pin(self.path),**{k:m[k] for k in ('symbols','pages','patches','state_bytes','interrupt_resume','wake_query')})
  self.assertEqual(bind_state_module({'native_modules':[row]},self.path,m),136)
  for field in ('wake_query','interrupt_resume'):
   bad=copy.deepcopy(row);bad[field]={}
   with self.assertRaises(AssertionError):bind_state_module({'native_modules':[bad]},self.path,m)
 def test_true_resume_and_distinct_cancel_phases(self):
  for phase,g,c in [(1,0,0),(2,1,0),(3,1,0),(4,1,0),(5,1,1),(1,1,1)]:
   state=decode_state(self.raw(phase,g,c),self.module);self.assertEqual(state['phase'],phase)
  for error in (-1,-2,-3,-4,-12,-13,-14):
   for phase in (6,7,1):
    for g in (0,1):
     state=decode_state(self.raw(phase,g,g,error),self.module)
     self.assertEqual(state['last_error'],error)
     for kind in ('capture','sleep','wake'):
      with self.assertRaises(AssertionError):final_phase(state,kind,kind=='sleep',1)
 def test_cancel_crc_generation_phase_error_and_borrow_negatives(self):
  for phase in (1,6,7):
   raw=self.raw(phase,error=-14)
   for i,value in [(26,0),(28,1),(3,1),(27,(-5)&0xffffffff),(27,(-10)&0xffffffff),(27,(-11)&0xffffffff)]:
    with self.subTest(phase=phase,index=i,value=value),self.assertRaises(AssertionError):decode_state(word(raw,i,value),self.module)
  for phase,g,c,error in [(6,0,0,0),(7,0,0,0),(4,1,0,-14),(5,1,1,-14),(6,1,0,-14),(5,0,0,0),(4,1,1,0),(8,0,0,0)]:
   with self.subTest(phase=phase,g=g,c=c,error=error),self.assertRaises(AssertionError):decode_state(self.raw(phase,g,c,error),self.module)

if __name__=='__main__':unittest.main()
