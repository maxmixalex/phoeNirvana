"""Fail-closed acceptance and input binding for offline nested storage runs."""
from pathlib import Path
import hashlib,json
MAX_GENERATION=0xffffffff

def require(ok,message):
 if not ok:raise ValueError(message)
def pin(path):
 p=Path(path).resolve(strict=True)
 with p.open('rb')as f:h=hashlib.file_digest(f,'sha256').hexdigest()
 return dict(path=str(p),bytes=p.stat().st_size,sha256=h)
def verify_pin(record):
 require(isinstance(record,dict)and set(record)=={'path','bytes','sha256'},'incomplete file pin')
 require(pin(record['path'])==record,'file pin mismatch: '+str(record.get('path')))
 return record
def read_pinned(record):verify_pin(record);return json.loads(Path(record['path']).read_text())
def valid_generation(g):return type(g)is int and 0<=g<=MAX_GENERATION
def advance_generation(g):
 require(valid_generation(g)and g<MAX_GENERATION,'upper generation exhausted or invalid')
 return g+1

def system_failures(report,storage):
 failures=[]
 if report.get('returncode')!=0 or report.get('server_returncode')!=0:failures.append('process failure')
 s=report.get('summary')or{}
 if s.get('stop_reason')!='guest-time-limit':failures.append('model stop '+str(s.get('stop_reason')))
 f=s.get('fault_state')
 if s.get('unsupported_accesses')!=0 or not isinstance(f,dict)or any(f.get(k)!=0 for k in ['address','data_status','instruction_status']):failures.append('CPU fault/unsupported access or missing field')
 if not isinstance(storage,dict)or storage.get('schema')!='si2-original31-container-disk-server/1' or storage.get('completion')!='transport_closed' or storage.get('inputs_unchanged')is not True or any(storage.get(k)for k in ['error','state_error','close_error']):failures.append('storage service did not complete cleanly')
 if not report.get('nand_audit_complete')is True or report.get('nand_mutation_intents')!=0:failures.append('NAND audit/mutation failure')
 if report.get('inputs_unchanged')is not True:failures.append('protected inputs changed or unverified')
 return failures

def validate_candidate(candidate,storage_record):
 require(candidate.get('schema')=='si2-nested-stock31-storage-candidate/1','not a storage candidate')
 require(valid_generation(candidate.get('logical_generation')),'invalid upper generation')
 require(candidate.get('server_report')==storage_record,'candidate server report binding')
 storage=read_pinned(storage_record)
 require(storage.get('schema')=='si2-original31-container-disk-server/1'and storage.get('completion')=='transport_closed'and storage.get('inputs_unchanged')is True and not any(storage.get(k)for k in ['error','state_error','close_error']),'invalid storage completion')
 require(storage.get('candidate_media')=={k:candidate[k]for k in ['outer','oracle','outer_state','identity','logical_generation','container_entry','outside']},'candidate media/state/generation binding')
 verify_pin(candidate['outer']);verify_pin(candidate['oracle'])
 return storage

def accepted_manifest(candidate_path,report_path,snapshot,runtime,invocation):
 candidate_pin=pin(candidate_path);candidate=json.loads(Path(candidate_path).read_text());report_pin=pin(report_path);report=json.loads(Path(report_path).read_text())
 storage=validate_candidate(candidate,report.get('storage_report'))
 require(report.get('schema')=='si2-complete-os-native31-container-run/1'and report.get('pass')is True and not system_failures(report,storage),'unaccepted full-model result')
 snap=pin(snapshot);require(snap==report.get('snapshot')and snap in report.get('artifacts',[]),'snapshot role not bound by accepted result')
 invocation_pin=pin(invocation);runtime_pin=pin(runtime)
 require(report.get('invocation')==invocation_pin,'invocation not bound by runner result')
 bound_invocation=read_pinned(invocation_pin);require(runtime_pin==bound_invocation.get('runtime')and runtime_pin in bound_invocation.get('inputs',[]),'runtime role not bound by executed invocation')
 result=dict(candidate);result['schema']='si2-nested-stock31-accepted-system/1'
 result['acceptance']=dict(runner_result=report_pin,storage_candidate=candidate_pin,snapshot=snap,runtime=runtime_pin,invocation=invocation_pin)
 return result

def load_ready(path):
 ready=json.loads(Path(path).read_text());require(valid_generation(ready.get('logical_generation')),'invalid upper generation')
 schema=ready.get('schema')
 if schema=='si2-nested-stock31-ready/1'and 'result'in ready and 'server_report'not in ready:
  require(ready['logical_generation']==0,'provision upper generation must be zero')
  proof=read_pinned(ready['result'])
  require(proof.get('schema')=='si2-nested-stock31-provision/1'and proof.get('pass')is True and proof.get('source_inputs_unchanged')is True,'provision proof not accepted')
  fresh=proof.get('phases',{}).get('fresh',{}).get('outer',{})
  require(fresh.get('readonly')is True and fresh.get('counts',{}).get('write',0)==0 and fresh.get('file')==ready.get('outer') and fresh.get('after')==ready.get('outer_state'),'provision fresh media binding')
  require(ready['oracle']in proof['inputs'],'provision oracle binding')
 elif schema=='si2-nested-stock31-accepted-system/1':
  acceptance=ready.get('acceptance')or{}
  proof=read_pinned(acceptance.get('runner_result'))
  candidate=read_pinned(acceptance.get('storage_candidate'))
  storage=validate_candidate(candidate,ready.get('server_report'))
  require({k:v for k,v in ready.items()if k not in ['schema','acceptance']}=={k:v for k,v in candidate.items()if k!='schema'},'accepted manifest differs from bound candidate')
  require(proof.get('schema')=='si2-complete-os-native31-container-run/1'and proof.get('pass')is True and not system_failures(proof,storage),'parent full-model run not accepted')
  require(proof.get('storage_report')==ready.get('server_report'),'runner/server report binding')
  verify_pin(acceptance['snapshot']);require(acceptance['snapshot']==proof.get('snapshot')and acceptance['snapshot']in proof.get('artifacts',[]),'snapshot role pairing mismatch')
  verify_pin(acceptance['runtime']);verify_pin(acceptance['invocation'])
  require(proof.get('invocation')==acceptance['invocation'],'accepted invocation differs from executed runner result')
  invocation=read_pinned(acceptance['invocation']);require(acceptance['runtime']==invocation.get('runtime')and acceptance['runtime']in invocation.get('inputs',[]),'runtime role/invocation binding')
 else:raise ValueError('storage-only, failed, wall-limited or diagnostic state is not a consumable ready')
 verify_pin(ready['outer']);verify_pin(ready['oracle'])
 return ready

def preflight_reference(config,reference,runtime):
 require(reference.get('resume_without_payload')is False,'only reference cold boots accepted')
 refs=reference.get('inputs');require(isinstance(refs,list)and refs,'reference input pins required')
 for record in refs:verify_pin(record)
 argv=reference.get('argv');env=reference.get('environment')or{}
 require(isinstance(argv,list)and argv,'missing reference argv')
 def pinned_path(path):
  p=pin(path);require(p in refs,'actual input absent from reference pins: '+str(path));return p
 def same(a,b):require(pin(a)==pin(b),'actual argv/env/config input mismatch')
 def option(flag):
  positions=[i for i,v in enumerate(argv)if v==flag];require(len(positions)<=1,'repeated input option '+flag)
  return argv[positions[0]+1]if positions else None
 same(argv[0],config['binary']);pinned_path(argv[0]);pinned_path(config['runtime'])
 require(env.get('PN_NAND_READONLY')=='1','reference NAND readonly policy absent')
 for key,cfg,flag in [('PN_AUDIT_SNAPSHOT_FLASH','nand','--nand'),('PN_AUDIT_SNAPSHOT_BOOT1','boot1','--bootrom')]:
  require(env.get(key),'reference audit input missing');same(env[key],config[cfg]);pinned_path(env[key])
  actual=option(flag)
  if actual is not None:same(actual,config[cfg]);pinned_path(actual)
 for flag in ['--snapshot-in','--payload']:
  require(option(flag)is not None,'missing cold-boot input '+flag);pinned_path(option(flag))
 same(option('--payload'),runtime['model_image']['path'])
 if config.get('fixed_time'):
  require(env.get('LD_PRELOAD'),'reference fixed time absent');same(env['LD_PRELOAD'],config['fixed_time']);pinned_path(env['LD_PRELOAD'])
 else:require(not env.get('LD_PRELOAD'),'unbound preload')
 for i,v in enumerate(argv):
  if v=='--send-file':pinned_path(argv[i+1])
 return dict(reference_pins_verified=len(refs),actual_argv_env_config_inputs_match=True)
