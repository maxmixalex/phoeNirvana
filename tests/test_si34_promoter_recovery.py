"""Host admission negatives only; no guest or hardware acceptance."""
import copy,sys,unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tools/si34_launcher_handoff'),str(ROOT/'host')]
from promotion_recovery import cold_command,cold_environment,validate_build_identity,reconstructed,MEDIA_SHA,FAULT_SHA,cold_receipts
class RecoveryBoundaryTests(unittest.TestCase):
 def test_cold_command_has_no_snapshot_input_or_actions(self):
  roles={x:{'path':'/'+x}for x in ('model','boot1','fixed_time')};cmd=cold_command(roles,Path('/cold/media.child.raw'),Path('/cold'))
  for item in ('--snapshot-in','--payload','--raw','--key-at-us','--touch-at-us','--send-file','--get-file','--usb-list','--stop-pc'):self.assertNotIn(item,cmd)
  for name,value in [('entry','0'),('boot1','/boot1'),('flash','/cold/media.child.raw'),('max-guest-us','60000000'),('max-instructions','8000000000'),('max-wall-seconds','330')]:self.assertEqual(cmd[cmd.index('--'+name)+1],value)
  env=cold_environment(roles,Path('/cold/media.child.raw'),Path('/cold'));self.assertEqual(env['PN_NAND_READONLY'],'1');self.assertEqual(env['PN_AUDIT_SNAPSHOT_FLASH'],'/cold/media.child.raw');self.assertFalse(any(x.startswith('PNR_')for x in env))
 def test_exact_build_identity_rejects_changed_identity(self):
  b=dict(new_container={'bytes':1,'sha256':'new'},expected_old_container={'bytes':2,'sha256':'old'},source_transport_remote='/phoe-os.pnsc.tns',source_native_path='/documents/phoe-os.pnsc.tns',target_native_path='/phoe-os.pnsc',backup_native_path='/phoe-os.previous.pnsc.tns',inputs={x:{'path':'/'+x,'bytes':3,'sha256':x}for x in ('binding','container','launcher_build','previous_launcher')},immutable_intent={'path':'/intent','bytes':633,'sha256':'intent'},artifact={'bytes':6724,'sha256':'be98f5427f16a1094aa5194f9abfb861c6e6cd9886e4a61a17bae7d029fc7ef1'})
  validate_build_identity(b,copy.deepcopy(b))
  for key in ('new_container','expected_old_container','source_transport_remote','source_native_path','target_native_path','backup_native_path','immutable_intent','artifact'):
   bad=copy.deepcopy(b);bad[key]={'bytes':0,'sha256':'wrong'}
   with self.subTest(key=key),self.assertRaises(ValueError):validate_build_identity(b,bad)
  for key in b['inputs']:
   bad=copy.deepcopy(b);bad['inputs'][key]['sha256']='wrong'
   with self.subTest(key=key),self.assertRaises(ValueError):validate_build_identity(b,bad)
 def test_fault_cannot_be_blessed_or_other_media_substituted(self):
  r=dict(schema='si34-forensic-committed-media-reconstruction/1',failed_RESULT={'sha256':FAULT_SHA},forensic_media={'bytes':138412032,'sha256':MEDIA_SHA},accepted_pair_created=False,failed_CPU_snapshot_restored_or_resumed=False,previous_model_segment_accepted=False)
  for key in ('accepted_pair_created','failed_CPU_snapshot_restored_or_resumed','previous_model_segment_accepted'):
   bad=copy.deepcopy(r);bad[key]=True
   with self.subTest(key=key),self.assertRaises(ValueError):reconstructed(bad)
  for name in ('failed_RESULT','forensic_media'):
   bad=copy.deepcopy(r);bad[name]['sha256']='wrong'
   with self.subTest(key=name),self.assertRaises(ValueError):reconstructed(bad)
 def test_cold_receipt_rejects_scope_changes(self):
  p=dict(schema='si34-promoter-forensic-cold-plan/1',guest_executed=False,physical_execution_allowed=False,CPU_RAM_controller_fresh=True,snapshot_input=None,payload_input=None,ordinary_input_events=[],forensic_source_not_accepted_pair=True,source={});inv=dict(schema='si34-promoter-forensic-cold-invocation/1',source={});cold=dict(source={},failed_parent_accepted=False,failed_CPU_resumed=False,actual_Boot1_entry=0,physical_hardware=False)
  for key,value in [('guest_executed',True),('physical_execution_allowed',True),('CPU_RAM_controller_fresh',False),('snapshot_input','fault.snp'),('payload_input','payload'),('ordinary_input_events',['enter'])]:
   bad=copy.deepcopy(p);bad[key]=value
   with self.subTest(key=key),self.assertRaises(ValueError):cold_receipts(cold,bad,inv,{})
  for key,value in [('failed_parent_accepted',True),('failed_CPU_resumed',True),('actual_Boot1_entry',0x10000000),('physical_hardware',True)]:
   bad=copy.deepcopy(cold);bad[key]=value
   with self.subTest(key=key),self.assertRaises(ValueError):cold_receipts(bad,p,inv,{})
if __name__=='__main__':unittest.main()
