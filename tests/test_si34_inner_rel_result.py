"""Explicit host receipt fixture; these tests never execute/qualify a filesystem."""
import copy,gzip,hashlib,io,json,os,struct,sys,tempfile,unittest
from unittest.mock import patch
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
from prepare_si34_inner_inventory import ROOT,pin
from run_si34_inner_rel import validate_worker_result,worker_admission,validate_completed,BUDGET,output_paths
from si34_inner_audit import fixed_environment
import si34_inner_capacity as capacity
from si34_inner_rel_inventory import FIRST,NEXT,CLOSE_DIR,OPEN,READ,CLOSE,END,DirectoryTrace,LOW_FIRST,LOW_NEXT
RAW=Path(os.environ.get('SI34_CAPACITY_CONTROL_RAW',ROOT.parent/'recovery/inputs/history-entry/history/inputs/CM24.raw'))
ADAPTER=Path(os.environ.get('SI34_CAPACITY_CONTROL_ADAPTER',ROOT.parent/'recovery/lean-inputs/library/files/reference/phoe-si2-logical-block-evidence/logical_adapter.elf'))

def call(pc,args,rc):return dict(entry=hex(pc),args=args,**{'return':rc},completed=True,ABI_preserved=True,error=None,mode=16,elapsed_seconds=.001,generation_before=0,generation_after=0)

@unittest.skipUnless(RAW.exists()and ADAPTER.exists(),'exact original raw and adapter required for format-word controls')
class ResultControls(unittest.TestCase):
 def setUp(self):
  self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
  self.root=Path(self.temp.name);self.out=self.root/'native';self.out.mkdir()
  (self.root/'REQUEST.json').write_text('{}');logical=self.root/'logical.bin';logical.write_bytes(b'logical fixture only')
  self.r=dict(raw=pin(RAW),adapter=pin(ADAPTER),logical=pin(logical))
  self.assertEqual(self.r['raw']['sha256'],'84fc9beb8e60ed643109bb264c8a538dc056142d425f3bf304d4919e5e3640bc')
  self.assertEqual(self.r['adapter']['sha256'],'87092f8485d8fcf2cae9120c96ebd5ced4726d2351d06346b77cfc047c543ee5')
  data=RAW.read_bytes();words={hex(a):data[a-0x10000000:a-0x10000000+4].hex()for a in (0x1049574c,0x104cad58,0x104bb550,0x104c6a14)}
  from elftools.elf.elffile import ELFFile
  elf=ELFFile(io.BytesIO(ADAPTER.read_bytes()));symbols={x.name:x['st_value']for x in elf.get_section_by_name('.symtab').iter_symbols()}
  patches=[dict(address=hex(a),original=data[a-0x10000000:a-0x10000000+8].hex(),replacement=(bytes.fromhex('04f01fe5')+struct.pack('<I',symbols[name])).hex(),symbol=name,model_RAM_only=True)for a,name in ((0x104ab130,'plb_read'),(0x104ab1b8,'plb_write'),(0x104aa35c,'plb_discard'))]
  prefix=[call(0x104b7614,[0x30006134,8192],1),
   call(symbols['plb_init'],[0x20000000,0x30007008,8192,0x30000000,0x30400000],0),
   call(0x10499c18,[0x3000c000],0),call(0x104cd500,[0x30007a00],0),
   call(0x1049a088,[0x30007a00,0x30007a20,0x30007a40,0],0),
   call(0x10499518,[],0),call(0x1049983c,[],0),call(0x10496be8,[0],0)]
  calls=prefix+[call(capacity.API,capacity.ARGS,0),call(FIRST,[0x3000a100,0x30007a00],0),call(NEXT,[0x3000a100],END),call(CLOSE_DIR,[0x3000a100],0),
   call(OPEN,[0,0x30007a00,0,256],3),call(READ,[3,0x30008000,4],4),call(READ,[3,0x30008000,1],0),call(CLOSE,[3],0),call(capacity.API,capacity.ARGS,0)]
  trace=DirectoryTrace()
  for i,c in enumerate(calls):
   pc=int(c['entry'],16);trace.begin(i,pc)
   if pc==FIRST:
    parent=trace.enter(LOW_FIRST,0x104cc614,0x303ffe00,[0x30008000,0x30010000,0,65535],0x30010008)
    child=trace.enter(LOW_NEXT,0x104d3228,0x303ffce0,[0x30010008,0,0,0],None)
    trace.returned(child,0x104d3228,0x303ffce0,0);trace.returned(parent,0x104cc614,0x303ffe00,0)
   elif pc==NEXT:
    row=trace.enter(LOW_NEXT,0x104cc858,0x303ffe00,[0x30010008,0,0,0],None)
    trace.returned(row,0x104cc858,0x303ffe00,18)
   c.update(trace.end())
  capacity_data=bytearray(b'\xa5'*32);capacity_data[4]=1;struct.pack_into('<H',capacity_data,8,2048)
  struct.pack_into('<2I',capacity_data,12,4974,8192)
  events=[capacity.lower_event(index,capacity.LOWER_RETURN,capacity.SP-4,capacity.SP-0x48,0,
      struct.pack('<6I',2048,8192,5000,3192,0,0))for index in(8,len(calls)-1)]
  queries=[dict(phase=phase,call_index=event['call_index'],output_hex=capacity_data.hex(),lower_event=event)
      for phase,event in zip(('after_native_mount_before_inventory','after_complete_inventory'),events)]
  self.capacity_blob=bytes(capacity_data)*2
  sha=hashlib.sha256(b'data').hexdigest();self.v=dict(schema='si34-captured-inner-REL-inventory/4-capacity',passed=True,
   request=pin(self.root/'REQUEST.json'),script=pin(ROOT/'tools/si34_inner_rel_worker.py'),**self.r,
   logical_before=self.r['logical'],logical_after=self.r['logical'],raw_unchanged=True,
   media_before=dict(source=self.r['logical'],sectors=8192,generation=0,readonly=True),media_after=dict(source=self.r['logical'],sectors=8192,generation=0,readonly=True),generation_before=0,generation_after=0,
   native_call_safe=True,explicit_single_task_fixture=True,original_snapshot_resumed=False,GUI_inventory=False,full_guest_boot=False,hardware=False,elapsed_seconds_total=.1,
   VFS_original_init_completed=True,REL_existing_volume_reopened=True,capacity_bytes=8192*2048,A_mount_call=copy.deepcopy(prefix[4]),
   no_format_or_filesystem_write_allowed=True,trace_events=1,model_RAM_only_restorations=patches,transport={'1':1},format_denial_words=words,calls=calls,
   lower_directory_returns=trace.rows,capacity_contract=capacity.contract(data),capacity_events=events,capacity_queries=queries,
   native_capacity=capacity.validate(calls,queries,events,self.capacity_blob,8192),
   inventory=dict(full_directory_and_file_reads=True,entries=[dict(path='A:\\one.tns',bytes=4,attr=0,sha256=sha)],
    directories=[dict(path='A:\\',clean_end=True,closed_if_opened=True)],
    files=[dict(path='A:\\one.tns',read_bytes=4,EOF=True,close=0,sha256=sha)],total_file_bytes=4))
 def validate(self,v):
  (self.out/'capacity.ram.bin').write_bytes(self.capacity_blob)
  (self.out/'capacity-events.jsonl').write_text(''.join(json.dumps(x)+'\n'for x in v['capacity_events']))
  (self.out/'RESULT.json').write_text(json.dumps(v))
  (self.out/'call-journal.jsonl').write_text(''.join(json.dumps(x)+'\n'for x in v['calls']))
  with gzip.open(self.out/'logical-trace.jsonl.gz','wt')as f:f.write(json.dumps(dict(op='read',lba=0,count=1))+'\n')
  return validate_worker_result(self.r,self.out)
 def monitor_fixture(self):
  self.validate(self.v)
  request=self.root/'REQUEST.json';r=dict(**self.r,worker_argv=['explicit-host-fixture'],environment=fixed_environment(),budget=BUDGET)
  e=dict(schema='si34-inner-REL-execution/4-capacity',request=pin(request),argv=r['worker_argv'],environment=r['environment'],budget=BUDGET,monitor_pid=1,process_group='worker-owned-session')
  (self.root/'EXECUTION.json').write_text(json.dumps(e))
  for name in ('worker.stdout','worker.stderr'):(self.root/name).write_text('explicit host receipt fixture\n')
  m=dict(schema='si34-inner-REL-executor-result/4-capacity',passed=True,returncode=0,outer_monitor_enforced=True,post_run_inputs_readmitted=True,process_group_terminated_and_leader_reaped=True,RSS_scope='complete-worker-process-group',
   request=pin(request),invocation=pin(self.root/'EXECUTION.json'),elapsed_seconds=1,peak_RSS_KiB=100,
   native_result=pin(self.out/'RESULT.json'),output_files=[pin(p)for p in output_paths(self.out)])
  return request,r,m
 def completed(self,request,r,m):
  (self.root/'EXECUTOR-RESULT.json').write_text(json.dumps(m))
  with patch('run_si34_inner_rel.validate_request',return_value=(r,self.out)):
   return validate_completed(request)
 def test_complete_output_bytes_cannot_be_dropped_or_relabelled(self):
  request,r,m=self.monitor_fixture();self.assertTrue(self.completed(request,r,m)[2]['passed'])
  changed=[]
  changed.append([]);changed.append(m['output_files'][:-1]);changed.append(m['output_files']+[m['output_files'][0]])
  duplicate=copy.deepcopy(m['output_files']);duplicate[-1]=duplicate[0];changed.append(duplicate)
  extra=self.root/'foreign';extra.write_bytes(b'foreign')
  wrong=copy.deepcopy(m['output_files']);wrong[-1]=pin(extra);changed.append(wrong)
  for rows in changed:
   bad=copy.deepcopy(m);bad['output_files']=rows
   with self.subTest(rows=len(rows)),self.assertRaises(ValueError):self.completed(request,r,bad)
  with gzip.open(self.out/'logical-trace.jsonl.gz','wt')as f:f.write('  {"op":"read","lba":0,"count":1}\n')
  with self.assertRaisesRegex(ValueError,'input pin differs'):self.completed(request,r,m)
  m['output_files']=[]
  with self.assertRaisesRegex(ValueError,'complete unique output'):self.completed(request,r,m)
 def test_missing_or_changed_init_mount_and_unknown_calls_rejected(self):
  for mutate in (lambda v:v['calls'].__delitem__(slice(0,8)),lambda v:v['calls'][4].update(**{'return':1}),
   lambda v:v.update(VFS_original_init_completed=False),lambda v:v.update(REL_existing_volume_reopened=False),
   lambda v:v['A_mount_call'].update(**{'return':1}),lambda v:v['calls'].append(call(0x10499518,[],0)),
   lambda v:v['calls'].insert(8,call(0x10499518,[],0))):
   v=copy.deepcopy(self.v);mutate(v)
   with self.assertRaises(ValueError):self.validate(v)
 def test_worker_requires_actual_monitored_parent(self):
  # Isolate the wrapper gate; this fixture does not substitute for capture admission.
  request=self.root/'REQUEST.json';r=dict(worker_argv=['explicit-host-fixture'],environment=fixed_environment(),budget=BUDGET)
  with patch('run_si34_inner_rel.validate_request',return_value=(r,self.out)),patch('run_si34_inner_rel.os.getpgrp',return_value=os.getpid()):
   with self.assertRaises(FileNotFoundError):worker_admission(request)
   receipt=dict(schema='si34-inner-REL-execution/4-capacity',request=pin(request),argv=r['worker_argv'],environment=r['environment'],budget=BUDGET,monitor_pid=os.getppid()+1,process_group='worker-owned-session')
   (self.root/'EXECUTION.json').write_text(json.dumps(receipt))
   with self.assertRaisesRegex(ValueError,'monitored parent'):worker_admission(request)
 def test_report_requires_complete_outer_monitor(self):
  request=self.root/'REQUEST.json';r=dict(worker_argv=['explicit-host-fixture'],environment=fixed_environment(),budget=BUDGET)
  e=dict(schema='si34-inner-REL-execution/4-capacity',request=pin(request),argv=r['worker_argv'],environment=r['environment'],budget=BUDGET,monitor_pid=1,process_group='worker-owned-session')
  (self.root/'EXECUTION.json').write_text(json.dumps(e))
  m=dict(schema='si34-inner-REL-executor-result/4-capacity',passed=True,returncode=0,outer_monitor_enforced=True,post_run_inputs_readmitted=True,process_group_terminated_and_leader_reaped=True,RSS_scope='complete-worker-process-group',request=pin(request),invocation=pin(self.root/'EXECUTION.json'),elapsed_seconds=1,peak_RSS_KiB=100,native_result={},output_files=[])
  for key,value in [('outer_monitor_enforced',False),('post_run_inputs_readmitted',False),('returncode',1),('elapsed_seconds',346),('peak_RSS_KiB',768*1024+1)]:
   bad=copy.deepcopy(m);bad[key]=value;(self.root/'EXECUTOR-RESULT.json').write_text(json.dumps(bad))
   with self.subTest(key=key),patch('run_si34_inner_rel.validate_request',return_value=(r,self.out)),self.assertRaises(ValueError):validate_completed(request)
 def test_explicit_host_protocol_fixture(self):self.assertTrue(self.validate(self.v)['passed'])
 def test_pass_boolean_cannot_hide_failed_call_or_format_or_mutation(self):
  for mutate in (lambda v:v['calls'][-1].update(**{'return':1}),lambda v:v.update(format_attempt='0x104cad58'),
   lambda v:v['transport'].update({'2':1}),lambda v:v['calls'][0].update(ABI_preserved=False),
   lambda v:v['format_denial_words'].update({'0x104cad58':'00000000'}),
   lambda v:v.update(trace_events=2),lambda v:v['media_after'].update(readonly=False),
   lambda v:v['model_RAM_only_restorations'][0].update(replacement='00'*8),lambda v:v.update(native_call_safe=False)):
   v=copy.deepcopy(self.v);mutate(v)
   with self.assertRaises(ValueError):self.validate(v)
 def test_missing_EOF_or_directory_lower_end_rejected(self):
  v=copy.deepcopy(self.v);v['calls'].pop(-2)
  with self.assertRaises(ValueError):self.validate(v)
  v=copy.deepcopy(self.v);v['lower_directory_returns'][-1]['status']=5
  with self.assertRaises(ValueError):self.validate(v)
 def test_wrong_worker_role_and_incomplete_directory_rejected(self):
  v=copy.deepcopy(self.v);v['script']['sha256']='0'*64
  with self.assertRaises(ValueError):self.validate(v)
  v=copy.deepcopy(self.v);v['inventory']['directories'][0]['closed_if_opened']=False
  with self.assertRaises(ValueError):self.validate(v)

 def test_capacity_observations_must_be_complete_and_match_original_calls(self):
  for mutate in (lambda v:v['capacity_queries'].pop(),lambda v:v['capacity_events'].append(v['capacity_events'][0]),
   lambda v:v['capacity_queries'][0].update(output_hex='00'*32),
   lambda v:v['capacity_contract'].update(entry=0x10395410),
   lambda v:v['calls'][8]['args'].__setitem__(0,False),
   lambda v:v['native_capacity'].update(REL_reported_available_bytes=1),
   lambda v:v['capacity_events'][0].update(status=1)):
   v=copy.deepcopy(self.v);mutate(v)
   with self.subTest(mutate=mutate),self.assertRaises(ValueError):self.validate(v)

if __name__=='__main__':unittest.main()
