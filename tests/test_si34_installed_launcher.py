"""Admission negatives only: no installation, USB transfer or guest execution."""
import copy,json,sys,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
ROOT=Path(__file__).resolve().parents[1];sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tools/si34_launcher_handoff')]
import installed_launcher as m
from si34_launcher_manifest import file_pin

def upload_plan():
 inputs={'model':{'path':'/model'},'snapshot':{'path':'/pair'},'payload':{'path':'/payload'},'candidate':{'path':'/candidate'}}
 argv=['/model','--model','cm-cas','--cm-identity-profile','observed-cm-cas-20261205','--snapshot-in','/pair',
  '--max-guest-us','90000000','--max-instructions','12000000000','--max-wall-seconds','330','--no-instruction-tail',
  '--stop-on-bad','--stop-on-fault','--trace-limit','0','--io-trace-limit','0','--summary','/out/summary.json',
  '--trace','/out/trace.jsonl','--frame','/out/final.ppm','--frame-dir','/out','--snapshot-out','/out/final.snp',
  '--usb-after-us','500000','--send-file','/payload','/payload.pncz.tns','--get-file','/payload.pncz.tns','/out/readback-payload.pncz.tns',
  '--send-file','/candidate','/si34-live-v2.tns','--get-file','/si34-live-v2.tns','/out/readback-v2.tns','--stop-after-usb']
 return dict(phase='upload',argv=argv,UI={'seconds':90,'events':[]},run_directory='/out',expected_USB_actions=4,
  readbacks={'payload':'readback-payload.pncz.tns','candidate':'readback-v2.tns'},document_exports=[]),inputs
class InstalledLauncherBoundaries(unittest.TestCase):
 def test_only_explicit_complete_paired_upload(self):
  m.request_scope('upload',True,True,{'seconds':90,'events':[]});m.request_scope('ui',False,True,{'seconds':10,'events':[]})
  for phase,payload,child,ui in [('upload',False,True,{'seconds':90}),('upload',True,False,{'seconds':90}),
   ('container-put',True,True,{'seconds':90}),('ui',True,True,{'seconds':10}),('upload',True,True,{'seconds':91}),
   ('upload',True,True,{'seconds':True}),('upload',True,True,{'seconds':10,'events':[{'at':1,'keys':['enter']}]}),
   ('upload',True,True,{'seconds':10,'frames':[1]})]:
   with self.subTest(phase=phase,ui=ui),self.assertRaises(ValueError):m.request_scope(phase,payload,child,ui)
 def test_candidate_and_payload_are_build_pins_before_transfer(self):
  with tempfile.TemporaryDirectory()as tmp:
   p=Path(tmp);a=p/'launcher-live-vfs-experimental.tns';b=p/'payload';a.write_bytes(b'PRG candidate');b.write_bytes(b'exact PNCZ')
   build={'artifacts':[file_pin(a)],'paired_payload':file_pin(b)};inputs={'candidate':file_pin(a),'payload':file_pin(b)}
   m.candidate_inputs(inputs,build)
   for name in ('candidate','payload'):
    bad=copy.deepcopy(inputs);bad[name]['sha256']='0'*64
    with self.subTest(name=name),self.assertRaises(ValueError):m.candidate_inputs(bad,build)
   b.write_bytes(b'changed after declared hash')
   with self.assertRaises(ValueError):m.candidate_inputs(inputs,build)
 def test_upload_whole_argv_rejects_extra_actions_and_bounds(self):
  plan,inputs=upload_plan();m.execution_shape(plan,inputs)
  for extra in [['--key-at-us','1','0','1','1'],['--touch-at-us','1','.5','.5','1','0'],['--watch-pc','0x10000000'],
   ['--stop-pc','0x10000000'],['--frame-at-us','1'],['--usb-list','/'],['--send-file','/other','/other.tns']]:
   bad=copy.deepcopy(plan);bad['argv']+=extra
   with self.subTest(extra=extra),self.assertRaises(ValueError):m.execution_shape(bad,inputs)
  for flag,value in [('--max-guest-us','91000000'),('--max-instructions','12000000001'),('--max-wall-seconds','331'),
   ('--model','cx-cas'),('--snapshot-in','/wrong')]:
   bad=copy.deepcopy(plan);bad['argv'][bad['argv'].index(flag)+1]=value
   with self.subTest(flag=flag),self.assertRaises(ValueError):m.execution_shape(bad,inputs)
 def test_UI_cannot_reuse_upload_argv_or_add_undeclared_GET(self):
  plan,inputs=upload_plan();bad=copy.deepcopy(plan);bad['phase']='ui'
  with self.assertRaises(ValueError):m.execution_shape(bad,inputs)
  plan['phase']='ui';plan['argv']=plan['argv'][:plan['argv'].index('--usb-after-us')]
  plan.update(expected_USB_actions=0,readbacks={},document_exports=[]);m.execution_shape(plan,inputs)
  bad=copy.deepcopy(plan);bad['argv']+=['--get-file','/unknown.tns','/out/download-unknown.tns']
  with self.assertRaises(ValueError):m.execution_shape(bad,inputs)
  good=copy.deepcopy(plan);good['UI']['get_candidate']=True;good['expected_USB_actions']=1
  good['readbacks']={'candidate':'readback-v2.tns'};good['argv']+=['--usb-after-us','1000000','--get-file','/si34-live-v2.tns','/out/readback-v2.tns']
  m.execution_shape(good,inputs)
  bad=copy.deepcopy(good);bad['argv'][-2]='/different.tns'
  with self.assertRaises(ValueError):m.execution_shape(bad,inputs)
  doc=copy.deepcopy(plan);doc['UI']['document_exports']=[{'remote':'/user.tns','file':'download-user.tns','max_bytes':1024}]
  doc['document_exports']=[{'remote':'/user.tns','file':'download-user.tns','max_bytes':1024,'expected_input':None}]
  doc['expected_USB_actions']=1;doc['argv']+=['--usb-after-us','1000000','--usb-protocol','nnse','--get-file','/user.tns','/out/download-user.tns']
  m.execution_shape(doc,inputs)
 def test_installed_marker_cannot_be_lost(self):
  plan={'schema':'si34-live-launcher-execution-plan/2','inputs':{}}
  m.require_marker({'schema':'si34-live-launcher-model-result/2'},plan)
  for parent in [{'schema':m.RECOVERY_RESULT},{'schema':'si34-live-launcher-model-result/2','installed_launcher':{'phase':'upload'}}]:
   with self.assertRaises(ValueError):m.require_marker(parent,plan)
   m.require_marker(parent,dict(plan,installed_launcher={}))
  with self.assertRaises(ValueError):m.require_marker({'schema':'old'},dict(plan,inputs={'installation_completion':{}}))
 def test_UI_requires_exact_initial_payload_and_launcher_GET(self):
  def pin(n):return dict(path='/'+n,bytes=len(n),sha256=n)
  build_pin=pin('build');completion_pin=pin('completion');candidate=pin('launcher-live-vfs-experimental.tns');payload=pin('payload')
  build={'artifacts':[candidate],'paired_payload':payload};tag=dict(phase='upload',build=build_pin,completion=completion_pin)
  plan=dict(phase='upload',build=build_pin,paired_payload_uploaded=True,expected_USB_actions=4,
   readbacks={'payload':'readback-payload.pncz.tns','candidate':'readback-v2.tns'},argv=['exact'],environment={},inputs={},installed_launcher=tag,model_transition={'fixed':'profile'})
  inv=dict(plan=pin('plan'),argv=['exact'],environment={},inputs={},installed_launcher=tag)
  parent=dict(schema='si34-live-launcher-model-result/2',upload_and_GET_accepted=True,model_segment_accepted=True,source_inputs_unchanged=True,
   USB_all_actions_complete=True,installed_launcher=tag,plan=pin('plan'),invocation=pin('inv'),
   readbacks={n:dict(exact=True,expected=x,actual=x)for n,x in [('payload',payload),('candidate',candidate)]},
   summary={'usb_actions':[dict(kind=k,remote=r,finished=True,progress=100)for k,r in [('put-file','/payload.pncz.tns'),('get-file','/payload.pncz.tns'),('put-file','/si34-live-v2.tns'),('get-file','/si34-live-v2.tns')]]},
   explicit_model_transition={'fixed':'profile'},CP15_audit_coverage={'passed':True})
  def verify(p):
   with patch.object(m,'read_json',side_effect=[plan,inv]),patch.object(m,'pinned'):
    m.exact_upload(p,build_pin,completion_pin,build)
  verify(parent)
  for name in ('payload','candidate'):
   bad=copy.deepcopy(parent);bad['readbacks'][name]['actual']['sha256']='wrong'
   with self.subTest(name=name),self.assertRaises(ValueError):verify(bad)
  for key in ('upload_and_GET_accepted','model_segment_accepted','USB_all_actions_complete'):
   bad=copy.deepcopy(parent);bad[key]=False
   with self.subTest(key=key),self.assertRaises(ValueError):verify(bad)
  bad=copy.deepcopy(parent);bad['summary']['usb_actions'][1]['remote']='/other'
  with self.assertRaises(ValueError):verify(bad)
  bad=copy.deepcopy(parent);bad['CP15_audit_coverage']['passed']=False
  with self.assertRaises(ValueError):verify(bad)
 def test_transition_requires_prior_identity_and_exact_evidence(self):
  roles={k:{'path':'/'+k,'sha256':k}for k in ('model','boot1','fixed_time')}
  profile={'to_model':{'path':'/audit','sha256':m.AUDIT_MODEL_SHA},'model_build':{'path':'/build'},'encoding_tests':{'path':'/tests'},'source_comparison':{'path':'/comparison'}}
  inputs=dict(model=profile['to_model'],prior_model=roles['model'],boot1=roles['boot1'],fixed_time=roles['fixed_time'],
   model_build=profile['model_build'],encoding_tests=profile['encoding_tests'],model_source_comparison=profile['source_comparison'])
  with patch.object(m,'model_profile',return_value=profile):
   m.transition(inputs,profile,roles)
   with self.assertRaises(ValueError):m.transition(inputs,None,roles)
   for name in ('prior_model','model','boot1','fixed_time'):
    bad=copy.deepcopy(inputs);bad[name]={'path':'/other','sha256':'different'}
    with self.subTest(name=name),self.assertRaises(ValueError):m.transition(bad,profile,roles)
   wrong=copy.deepcopy(profile);wrong['source_comparison']={'path':'/different'}
   with self.assertRaises(ValueError):m.transition(inputs,wrong,roles)
if __name__=='__main__':unittest.main()
