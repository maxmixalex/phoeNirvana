"""Synthetic host boundary tests; never an installation/model success claim."""
import copy,hashlib,sys,unittest
from pathlib import Path
from unittest.mock import patch
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'tools'))
import check_si34_install_completion as m

def pin(name):return dict(path='/'+name,bytes=len(name),sha256=name)
def fixture():
 b=dict(new_container=pin('new'),expected_old_container=pin('old'),artifact=pin('r6'),immutable_intent=pin('intent'))
 rows=[dict(path=name,bytes=p['bytes'],sha256=p['sha256'],attr=32)for name,p in [
  ('A:\\phoe-os.pnsc',b['new_container']),('A:\\phoe-os.previous.pnsc.tns',b['expected_old_container']),
  ('A:\\documents\\si34-promote.tns',b['artifact']),('A:\\phoe-install-intent\\intent',b['immutable_intent']),
  ('A:\\documents\\user.tns',pin('user'))]]
 for name,data in [('probe-a',b'PNIA\0\1\2\3'),('probe-b',b'PNIB\4\5\6\7')]:
  rows.append(dict(path='A:\\phoe-install-intent\\'+name,bytes=8,sha256=hashlib.sha256(data).hexdigest(),attr=32))
 return b,rows
class CompletionBoundaries(unittest.TestCase):
 def test_complete_file_policy_rejects_changed_user_or_managed_bytes(self):
  b,rows=fixture();m.persistent_state(rows,b)
  native=dict(source_pins=[dict(pin('model'),sha256=m.NATIVE_MODEL)],inventory={'exact_matches_baseline':False})
  def compare(other):
   with patch.object(m,'read_json',return_value=native),patch.object(m,'inventory',side_effect=[(rows,{}),(other,{})]):
    return m.inventories(Path('/pre'),Path('/post'),pin('pre-media'),pin('post-media'),b)
  self.assertTrue(compare(copy.deepcopy(rows))['all_file_bytes_and_entries_unchanged'])
  for name in ['A:\\documents\\user.tns','A:\\phoe-os.pnsc','A:\\phoe-os.previous.pnsc.tns']:
   changed=copy.deepcopy(rows);next(x for x in changed if x['path']==name)['sha256']='changed'
   with self.subTest(path=name),self.assertRaises(ValueError):compare(changed)
  changed=copy.deepcopy(rows);changed.append(dict(path='A:\\unexpected',bytes=0,attr=16))
  with self.assertRaises(ValueError):compare(changed)
 def test_interrupted_probe_or_stage_does_not_become_completion(self):
  b,rows=fixture()
  for name in ['A:\\documents\\phoe-os.pnsc.tns','A:\\phoe-install-intent\\probe-c']:
   with self.subTest(path=name),self.assertRaises(ValueError):m.persistent_state(rows+[dict(path=name,bytes=0,sha256='x',attr=32)],b)
 def test_dialog_requires_exact_reviewed_success_frame(self):
  r=dict(schema='si34-promoter-success-dialog-review/1',result=pin('dialog'),frame=pin('frame'),direct_frame_inspection=True,
   title='Container staging',success_text='Exact new container verified.',success_dialog_visible=True,guest_state_modified=False)
  m.dialog_review(r,pin('dialog'),pin('frame'))
  for key,value in [('schema','ordinary-model-result'),('result',pin('other')),('frame',pin('wrong')),('direct_frame_inspection',False),
                    ('success_text','Promotion incomplete.'),('success_dialog_visible',False),('guest_state_modified',True)]:
   bad=copy.deepcopy(r);bad[key]=value
   with self.subTest(key=key),self.assertRaises(ValueError):m.dialog_review(bad,pin('dialog'),pin('frame'))
 def test_normal_return_cannot_be_substituted_by_success_modal(self):
  r=dict(schema='si34-promoter-returned-stock-review/1',result=pin('final'),frame=pin('frame'),direct_frame_inspection=True,
   original_stock_file_browser_visible=True,promotion_dialog_closed=True,guest_state_modified=False)
  m.returned_review(r,pin('final'),pin('frame'))
  for key in ('direct_frame_inspection','original_stock_file_browser_visible','promotion_dialog_closed'):
   bad=copy.deepcopy(r);bad[key]=False
   with self.subTest(key=key),self.assertRaises(ValueError):m.returned_review(bad,pin('final'),pin('frame'))
 def test_unknown_recovery_code_rejected_before_process(self):
  with patch.object(m,'read_json',return_value={'source':{'validator':pin('unknown')}}),patch.object(m,'pinned'),patch.object(m.subprocess,'run')as run:
   with self.assertRaises(ValueError):m.frozen_check(Path('/anchor'),[])
   run.assert_not_called()
 def test_cold_or_failed_model_receipt_is_not_an_install_completion(self):
  roles={k:pin(k)for k in ('model','boot1','fixed_time')};roles['model']['sha256']=m.MODEL
  build=pin('build');anchor=pin('anchor');promotion=dict(build=build,recovery_anchor=anchor)
  p=dict(schema='si34-ordinary-container-promotion-recovery-plan/1',guest_executed=False,physical_execution_allowed=False,
   build=build,ordinary_promotion=promotion,inputs=roles,argv=['exact'],environment={},phase='promotion-ui')
  inv=dict(schema='si34-ordinary-container-promotion-recovery-invocation/1',plan=pin('plan'),argv=['exact'],environment={},inputs=roles,ordinary_promotion=promotion)
  r=dict(schema=m.RECOVERY_SCHEMA,model_segment_accepted=True,source_inputs_unchanged=True,clean_model_segment=True,
   child_unchanged_during_guest=True,NAND_audit_complete=True,NAND_intent_commit_order_valid=True,returncode=0,forced_stop=None,physical_hardware=False,
   ordinary_promotion=promotion,plan=pin('plan'),summary=dict(stop_reason='guest-time-limit',unsupported_accesses=0,fault_state={'address':0}),
   materialized_media=dict(after=pin('nand'),applied_only_after_guest_terminated=True),paired_state=dict(NAND=pin('nand')))
  m.segment_receipts(r,p,inv,build,anchor,roles)
  for key,value in [('schema','si34-promoter-forensic-cold-result/1'),('model_segment_accepted',False),('NAND_audit_complete',False),('returncode',1),('forced_stop','bound'),('physical_hardware',True)]:
   bad=copy.deepcopy(r);bad[key]=value
   with self.subTest(key=key),self.assertRaises(ValueError):m.segment_receipts(bad,p,inv,build,anchor,roles)
  wrong=copy.deepcopy(inv);wrong['argv']=['different']
  with self.assertRaises(ValueError):m.segment_receipts(r,p,wrong,build,anchor,roles)
if __name__=='__main__':unittest.main()
