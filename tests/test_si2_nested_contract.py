"""Host-only acceptance negatives. These tests do not fabricate ARM evidence."""
from pathlib import Path
import copy,json,sys,tempfile,unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
import si2_nested_contract as c

class ContractTests(unittest.TestCase):
 def setUp(self):self.tmp=tempfile.TemporaryDirectory();self.r=Path(self.tmp.name)
 def tearDown(self):self.tmp.cleanup()
 def file(self,name,data=b'x'):
  p=self.r/name;p.write_bytes(data);return p
 def save(self,name,obj):return self.file(name,json.dumps(obj).encode())
 def pair(self):
  outer=self.file('outer',b'outer');oracle=self.file('oracle',b'oracle');snap=self.file('snapshot',b'snapshot');runtime=self.file('runtime',b'runtime')
  inv=self.save('invocation',{'inputs':[c.pin(runtime),c.pin(oracle)],'runtime':c.pin(runtime)})
  candidate=dict(schema='si2-nested-stock31-storage-candidate/1',outer=c.pin(outer),oracle=c.pin(oracle),outer_state={'uuid':'outer'},identity={'uuid':'container','generation':1,'sectors':15555},logical_generation=2,container_path='A:/phoe-os.pnsc',container_entry={'sha256':'content'},outside=[])
  storage=dict(schema='si2-original31-container-disk-server/1',completion='transport_closed',inputs_unchanged=True,error=None,state_error=None,close_error=None,candidate_media={k:candidate[k]for k in ['outer','oracle','outer_state','identity','logical_generation','container_entry','outside']})
  sp=self.save('storage',storage);candidate['server_report']=c.pin(sp);cp=self.save('candidate',candidate)
  report=dict(schema='si2-complete-os-native31-container-run/1',invocation=c.pin(inv),snapshot=c.pin(snap),pass_=True,returncode=0,server_returncode=0,summary=dict(stop_reason='guest-time-limit',unsupported_accesses=0,fault_state=dict(address=0,data_status=0,instruction_status=0)),storage_report=c.pin(sp),nand_audit_complete=True,nand_mutation_intents=0,inputs_unchanged=True,artifacts=[c.pin(snap)])
  report['pass']=report.pop('pass_');rp=self.save('result',report)
  return cp,rp,snap,runtime,inv,report
 def test_accepted_pair_and_MAX_generation_can_reopen(self):
  cp,rp,snap,rt,inv,report=self.pair()
  accepted=c.accepted_manifest(cp,rp,snap,rt,inv);ready=self.save('ready',accepted);self.assertEqual(c.load_ready(ready)['logical_generation'],2)
  self.assertTrue(c.valid_generation(0xffffffff));self.assertTrue(c.valid_generation(0));self.assertFalse(c.valid_generation(True));self.assertFalse(c.valid_generation(0x100000000))
  candidate=json.loads(cp.read_text());storage=json.loads((self.r/'storage').read_text());candidate['logical_generation']=0xffffffff;storage['candidate_media']['logical_generation']=0xffffffff
  sp=self.save('storage',storage);candidate['server_report']=c.pin(sp);cp=self.save('candidate',candidate);report['storage_report']=c.pin(sp);rp=self.save('result',report)
  ready=self.save('ready',c.accepted_manifest(cp,rp,snap,rt,inv));self.assertEqual(c.load_ready(ready)['logical_generation'],0xffffffff)
  self.assertEqual(c.advance_generation(0xfffffffe),0xffffffff)
  with self.assertRaises(ValueError):c.advance_generation(0xffffffff)
 def test_fault_stop_pc_wall_and_process_fail_cannot_publish(self):
  cp,rp,snap,rt,inv,base=self.pair()
  cases=[]
  for reason in ['wall-time-limit','stop-pc','instruction-limit','cpu-fault']:
   x=copy.deepcopy(base);x['summary']['stop_reason']=reason;cases.append(x)
  x=copy.deepcopy(base);x['summary']['fault_state']['address']=4;cases.append(x)
  x=copy.deepcopy(base);x['summary']['unsupported_accesses']=1;cases.append(x)
  x=copy.deepcopy(base);x['returncode']=2;cases.append(x)
  x=copy.deepcopy(base);x['nand_audit_complete']=False;cases.append(x)
  x=copy.deepcopy(base);x['nand_mutation_intents']=1;cases.append(x)
  for x in cases:
   rp.write_text(json.dumps(x))
   with self.assertRaises(ValueError):c.accepted_manifest(cp,rp,snap,rt,inv)
 def test_storage_candidate_and_legacy_server_READY_rejected(self):
  cp,*_=self.pair()
  with self.assertRaises(ValueError):c.load_ready(cp)
  x=json.loads(cp.read_text());x['schema']='si2-nested-stock31-ready/1';p=self.save('legacy',x)
  with self.assertRaises(ValueError):c.load_ready(p)
 def test_snapshot_media_generation_and_report_tampering_rejected(self):
  cp,rp,snap,rt,inv,base=self.pair();accepted=c.accepted_manifest(cp,rp,snap,rt,inv)
  for key,new in [('logical_generation',3),('outer_state',{'uuid':'wrong'}),('identity',{'uuid':'wrong'}),('outside',[{'path':'wrong'}])]:
   x=copy.deepcopy(accepted);x[key]=new;p=self.save('ready',x)
   with self.assertRaises(ValueError):c.load_ready(p)
  p=self.save('ready',accepted);snap.write_bytes(b'changed')
  with self.assertRaises(ValueError):c.load_ready(p)
 def test_creation_rejects_unbound_runtime_invocation_pair(self):
  cp,rp,snap,rt,inv,_=self.pair();other_rt=self.file('other-runtime',b'other');other_inv=self.save('other-invocation',{'inputs':[c.pin(other_rt)]})
  with self.assertRaises(ValueError):c.accepted_manifest(cp,rp,snap,other_rt,other_inv)
  with self.assertRaises(ValueError):c.accepted_manifest(cp,rp,snap,other_rt,inv)
 def test_published_ready_rejects_replaced_runtime_invocation_pair(self):
  cp,rp,snap,rt,inv,_=self.pair();accepted=c.accepted_manifest(cp,rp,snap,rt,inv)
  other_rt=self.file('other-runtime',b'other');other_inv=self.save('other-invocation',{'inputs':[c.pin(other_rt)]})
  accepted['acceptance']['runtime']=c.pin(other_rt);accepted['acceptance']['invocation']=c.pin(other_inv)
  ready=self.save('ready',accepted)
  with self.assertRaises(ValueError):c.load_ready(ready)
 def test_runtime_role_cannot_be_another_pinned_input(self):
  cp,rp,snap,rt,inv,_=self.pair();oracle=self.r/'oracle'
  with self.assertRaises(ValueError):c.accepted_manifest(cp,rp,snap,oracle,inv)
  accepted=c.accepted_manifest(cp,rp,snap,rt,inv);accepted['acceptance']['runtime']=c.pin(oracle)
  with self.assertRaises(ValueError):c.load_ready(self.save('ready',accepted))
 def test_snapshot_role_cannot_be_another_artifact(self):
  cp,rp,snap,rt,inv,report=self.pair();frame=self.file('frame',b'frame');report['artifacts'].append(c.pin(frame));rp=self.save('result',report)
  with self.assertRaises(ValueError):c.accepted_manifest(cp,rp,frame,rt,inv)
  accepted=c.accepted_manifest(cp,rp,snap,rt,inv);accepted['acceptance']['snapshot']=c.pin(frame)
  with self.assertRaises(ValueError):c.load_ready(self.save('ready',accepted))
 def test_missing_storage_completion_fields_are_failure(self):
  *_,base=self.pair();storage=json.loads((self.r/'storage').read_text())
  for k in ['schema','completion','inputs_unchanged']:
   x=copy.deepcopy(storage);del x[k];self.assertTrue(c.system_failures(base,x))
 def inputs(self):
  paths={k:self.file(k,k.encode())for k in ['binary','snapshot','nand','boot1','fixed_time','payload']}
  runtime={'model_image':{'path':str(paths['payload'])}};paths['runtime']=self.save('runtime',runtime)
  cfg={k:str(paths[k])for k in ['binary','runtime','nand','boot1','fixed_time']}
  ref=dict(resume_without_payload=False,argv=[str(paths['binary']),'--snapshot-in',str(paths['snapshot']),'--payload',str(paths['payload'])],environment={'PN_NAND_READONLY':'1','PN_AUDIT_SNAPSHOT_FLASH':str(paths['nand']),'PN_AUDIT_SNAPSHOT_BOOT1':str(paths['boot1']),'LD_PRELOAD':str(paths['fixed_time'])},inputs=[c.pin(p)for p in paths.values()])
  return cfg,ref,runtime,paths
 def test_actual_reference_inputs_pass(self):
  cfg,ref,rt,paths=self.inputs();self.assertTrue(c.preflight_reference(cfg,ref,rt)['actual_argv_env_config_inputs_match'])
 def test_explicit_nand_or_bootrom_mismatch_rejected(self):
  cfg,ref,rt,paths=self.inputs();wrong=self.file('wrong',b'other');ref['inputs'].append(c.pin(wrong))
  for flag in ['--nand','--bootrom']:
   x=copy.deepcopy(ref);x['argv'] += [flag,str(wrong)]
   with self.assertRaises(ValueError):c.preflight_reference(cfg,x,rt)
 def test_env_config_and_stale_reference_rejected(self):
  cfg,ref,rt,paths=self.inputs();wrong=self.file('wrong',b'other');x=copy.deepcopy(cfg);x['nand']=str(wrong)
  with self.assertRaises(ValueError):c.preflight_reference(x,ref,rt)
  paths['snapshot'].write_bytes(b'changed')
  with self.assertRaises(ValueError):c.preflight_reference(cfg,ref,rt)
 def test_duplicate_input_flag_rejected(self):
  cfg,ref,rt,paths=self.inputs();ref['argv'] += ['--nand',str(paths['nand']),'--nand',str(paths['nand'])]
  with self.assertRaises(ValueError):c.preflight_reference(cfg,ref,rt)
if __name__=='__main__':unittest.main()
