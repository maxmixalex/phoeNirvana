#!/usr/bin/env python3
"""Closed, monitored second-stage original ARM REL component executor."""
import argparse,gzip,hashlib,io,json,os,shutil,struct,subprocess,sys,tempfile,time
from pathlib import Path
from prepare_si34_inner_inventory import ROOT,pin,checked,require
from si34_inner_admission import source_pins,python_contract,complete_output_pins
from si34_inner_audit import fixed_environment
from si34_inner_frozen_parent import validate_parent
from si34_inner_process_group import group_rss,stop_group
import si34_inner_capacity as capacity
from si34_manage import Source,native_tool,copy_fd,recover_private,recovered_details

BUDGET=dict(total_wall_seconds=330,per_call_wall_seconds=20,per_call_instructions=300000000,
 maximum_entries=512,maximum_file_bytes=16<<20,maximum_RSS_MiB=768,host_timeout_seconds=345,
 maximum_output_MiB=64,minimum_free_MiB_prepare=1400,minimum_free_MiB_execute=1200,minimum_free_MiB_running=1050)
UUID='20261209000000000000000000002000'

def output_paths(out):
 return [out/name for name in ('RESULT.json','call-journal.jsonl','logical-trace.jsonl.gz','capacity.ram.bin','capacity-events.jsonl')]+[
  out.parent/name for name in ('EXECUTION.json','worker.stdout','worker.stderr')]

def new_output_bytes(out):
 paths=list(out.iterdir())if out.exists()else[]
 paths.extend(out.parent/n for n in ('worker.stdout','worker.stderr'))
 for p in paths:require(not p.is_symlink(),'output symlink forbidden')
 return sum(p.stat().st_size for p in paths if p.is_file())

def validate_request(path,*,strict_copy=True,inside_monitored_worker=False):
 require(sys.flags.optimize==0,'optimized Python forbidden')
 path=Path(path).resolve(strict=True);r=json.loads(path.read_text());out=path.parent/'native'
 require(r['schema']=='si34-inner-REL-inventory-request/4-capacity','new explicit CM24 capacity request required')
 require(r['sources']==source_pins()and r['python']==python_contract(),'complete source/Python closure differs')
 capture_request,capture_dir,capture,parent=validate_parent(checked(r['capture_result']),
  inside_monitored_worker=inside_monitored_worker)
 require(r['capture_parent']==parent,'exact frozen parent validation contract differs')
 require(r['source_pair']==capture_request['inputs']and r['original_native_capture']==capture['captured_container'],
  'capture/source roles differ')
 require(r['budget']==BUDGET and r['environment']==fixed_environment(),'fixed inner execution budget/environment differs')
 require(r['logical']['path']==str(path.parent/'logical.bin'),'fixed logical path required');checked(r['logical'])
 for name,sha in [('raw','84fc9beb8e60ed643109bb264c8a538dc056142d425f3bf304d4919e5e3640bc'),
                  ('adapter','87092f8485d8fcf2cae9120c96ebd5ced4726d2351d06346b77cfc047c543ee5')]:
  require(r[name]['sha256']==sha,'original ARM input differs');checked(r[name])
 require(r['capacity_contract']==capacity.contract(checked(r['raw']).read_bytes()),'exact native capacity contract required')
 from lean.resource_profiles import verify
 resource=verify(checked(r['resource_profile']))
 require(resource['contract_sha256']=='3c650f3c8f75700a9e955ce4403e3874ff07dbc9f75c427baf488db08cb3888a'
  and resource['samples_retained']and resource['sample_dependency_edges']==r['sample_edges'],
  'exact retained resource contract required')
 expected=[sys.executable,str(ROOT/'tools/si34_inner_rel_worker.py'),'--raw',r['raw']['path'],
  '--elf',r['adapter']['path'],'--logical-volume',r['logical']['path'],'--output',str(out),'--request',str(path)]
 require(r['worker_argv']==expected and r['executor_argv']==[sys.executable,str(Path(__file__).resolve()),
  '--request',str(path),'--execute-readonly-component'],'complete worker/executor command differs')
 if strict_copy:
  require(shutil.disk_usage(path.parent).free>=1200*1024**2,'strict copy resource window')
  with Source(checked(r['original_native_capture']))as source,native_tool()as(executable,proof),tempfile.TemporaryDirectory(prefix='inner-readmit-')as temp:
   fd=os.open(temp,os.O_RDONLY|os.O_DIRECTORY)
   try:
    copied,_=copy_fd(source.fd,fd,'check.pnsc');os.close(copied)
    state=recover_private(executable,fd,'check.pnsc',UUID);details=recovered_details(fd,'check.pnsc',state)
    require(details==r['strict_native_recovery']and state['sectors']==8192,'independent strict recovery differs')
    require(r['strict_engine']['source_files']==proof['source_files']and r['strict_engine']['compiler']==proof['compiler']
     and r['strict_engine']['manager_source']==proof['manager_source'],'strict engine provenance differs')
    with (Path(temp)/'check.pnsc').open('rb')as actual,(path.parent/'recovered.pnsc').open('rb')as recorded:
     while True:
      a=actual.read(1<<20);b=recorded.read(1<<20);require(a==b,'recovered copy differs')
      if not a:break
    with (Path(temp)/'check.pnsc').open('rb')as container,checked(r['logical']).open('rb')as logical:
     container.seek(22528)
     while True:
      a=container.read(1<<20);b=logical.read(1<<20);require(a==b,'logical bytes differ from exact recovered capture')
      if not a:break
   finally:os.close(fd)
 return r,out

def worker_admission(path):
 require(os.getpgrp()==os.getpid(),'worker must own the monitored process group')
 r,out=validate_request(path,inside_monitored_worker=True)
 e=json.loads((out.parent/'EXECUTION.json').read_text())
 require(e==dict(schema='si34-inner-REL-execution/4-capacity',request=pin(path),argv=r['worker_argv'],
  environment=r['environment'],budget=r['budget'],monitor_pid=os.getppid(),process_group='worker-owned-session'),
  'actual monitored parent execution required')
 require(not any(k in os.environ for k in ('LD_PRELOAD','LD_AUDIT','PYTHONOPTIMIZE','PYTHONSTARTUP'))
  and all(os.environ.get(k)==v for k,v in r['environment'].items()),'worker environment differs')
 return r

def validate_worker_result(r,out):
 v=json.loads((out/'RESULT.json').read_text())
 require(v['schema']=='si34-captured-inner-REL-inventory/4-capacity'and v['passed'] is True,'complete native worker result required')
 require(v['request']==pin(out.parent/'REQUEST.json')and v['script']==pin(ROOT/'tools/si34_inner_rel_worker.py')and
  v['raw']==r['raw']and v['adapter']==r['adapter']and v['logical_before']==v['logical_after']==r['logical'],
  'worker actual input/script identity differs')
 require(not any(v.get(k)for k in ('fatal_error','error','invalid','format_attempt','source_close_error','active_model_lock','logical_mutation_attempts'))
  and v['raw_unchanged']and v['media_before']==v['media_after']and v['generation_before']==v['generation_after']==0,
  'worker error or media change')
 require(v.get('native_call_safe')is True and v['explicit_single_task_fixture']is True and v['original_snapshot_resumed']is False and v['GUI_inventory']is False
  and v['full_guest_boot']is False and v['hardware']is False and v['no_format_or_filesystem_write_allowed']is True
  and 0<v['elapsed_seconds_total']<=330,'fixture scope or time differs')
 require(set(v['transport'])<={'1','3'},'logical mutation transport present')
 expected_media=dict(source=r['logical'],sectors=8192,generation=0,readonly=True)
 require(v['media_before']==v['media_after']==expected_media,'exact readonly logical backend required')
 trace=[]
 with gzip.open(out/'logical-trace.jsonl.gz','rt')as stream:
  for line in stream:
   require(len(trace)<250000 and len(line)<256,'bounded logical trace required');trace.append(json.loads(line))
 require(len(trace)==v['trace_events'],'logical trace length differs')
 counts={'1':0,'3':0}
 for event in trace:
  if event.get('op')=='read':
   require(set(event)=={'op','lba','count'}and type(event['lba'])is int and type(event['count'])is int
    and 0<=event['lba']and 1<=event['count']<=4 and event['lba']+event['count']<=8192,'logical read bounds differ')
   counts['1']+=1
  else:
   require(event=={'op':'readonly-sync'},'unknown logical operation');counts['3']+=1
 require({k:n for k,n in counts.items()if n}==v['transport'],'logical trace counters differ')
 raw=checked(r['raw']).read_bytes()
 expected={hex(a):raw[a-0x10000000:a-0x10000000+4].hex()for a in (0x1049574c,0x104cad58,0x104bb550,0x104c6a14)}
 require(v['format_denial_words']==expected,'original format-denial words differ')
 from elftools.elf.elffile import ELFFile
 elf=ELFFile(io.BytesIO(checked(r['adapter']).read_bytes()))
 symbols={s.name:s['st_value']for s in elf.get_section_by_name('.symtab').iter_symbols()}
 expected_patches=[dict(address=hex(a),original=raw[a-0x10000000:a-0x10000000+8].hex(),
  replacement=(bytes.fromhex('04f01fe5')+struct.pack('<I',symbols[name])).hex(),symbol=name,model_RAM_only=True)
  for a,name in ((0x104ab130,'plb_read'),(0x104ab1b8,'plb_write'),(0x104aa35c,'plb_discard'))]
 require(v['model_RAM_only_restorations']==expected_patches,'exact compiled adapter redirects required')
 calls=v['calls'];require(calls==[json.loads(x)for x in (out/'call-journal.jsonl').read_text().splitlines()],
  'complete original call journal differs')
 require(calls and all(c['completed']is True and c['ABI_preserved']is True and c['error'] is None and c['mode']==16
  and 0<c['elapsed_seconds']<=20.1 and c['generation_before']==c['generation_after']==0 for c in calls),
  'native call did not preserve ABI/mode')
 inv=v['inventory'];rows=inv['entries'];files=inv['files'];dirs=inv['directories']
 require(inv['full_directory_and_file_reads']and 0<len(rows)<=512 and len({x['path']for x in rows})==len(rows),
  'unique bounded complete inventory required')
 require(dirs and all(d['clean_end']and d['closed_if_opened']for d in dirs),'every directory must end and close')
 require(len({d['path']for d in dirs})==len(dirs)and set(d['path']for d in dirs)=={'A:\\'}|{x['path']+'\\'for x in rows if x['attr']&16},
  'complete directory traversal differs')
 disk_files={x['path']:x for x in rows if not x['attr']&16}
 require(len(files)==len(disk_files)and {f['path']for f in files}==set(disk_files),'every file read required')
 require(sum(f['read_bytes']for f in files)==inv['total_file_bytes']<=16<<20,'aggregate file read budget differs')
 from si34_inner_rel_inventory import FIRST,NEXT,CLOSE_DIR,OPEN,READ,CLOSE,END,validate_directory_call
 lower=v['lower_directory_returns'];previous=event=0
 for i,c in enumerate(calls):
  require(all(k in c and type(c[k])is int for k in ('call_index','lower_start','lower_end','lower_event_start','lower_event_end')),
   'complete outer/lower call metadata required')
  require(c['call_index']==i and c['lower_start']==previous and c['lower_event_start']==event and
   type(c['lower_end'])is int and previous<=c['lower_end']<=len(lower) and
   type(c['lower_event_end'])is int and event<=c['lower_event_end'],
   'complete outer/lower call intervals required')
  if int(c['entry'],16)not in(FIRST,NEXT):
   require(c['lower_end']==previous and c['lower_event_end']==event,'lower observation outside directory wrapper')
  previous=c['lower_end'];event=c['lower_event_end']
 require(previous==len(lower),'unassigned lower directory observations')
 # The prefix below is the exact original worker sequence. The first
 # original capacity helper returns nonzero; all subsequent init/mount calls
 # must return zero. These are component fixtures, not recovered GUI state.
 prefix=[(0x104b7614,[0x30006134,8192]),
  (symbols['plb_init'],[0x20000000,0x30007008,8192,0x30000000,0x30400000]),
  (0x10499c18,[0x3000c000]),(0x104cd500,[0x30007a00]),
  (0x1049a088,[0x30007a00,0x30007a20,0x30007a40,0]),
  (0x10499518,[]),(0x1049983c,[]),(0x10496be8,[0])]
 require(len(calls)>=len(prefix),'complete original initialization prefix required')
 for i,((pc,args),c)in enumerate(zip(prefix,calls)):
  require(c['entry']==hex(pc)and c['args']==args and type(c['return'])is int and
   (c['return']!=0 if i==0 else c['return']==0),'original initialization/mount call differs')
 require(v['VFS_original_init_completed']is True and v['REL_existing_volume_reopened']is True and
  v['capacity_bytes']==8192*2048 and v['A_mount_call']==calls[4],'original VFS/REL mount receipt differs')
 require(v['capacity_contract']==capacity.contract(raw),'actual capacity code contract differs')
 capacity_events=[json.loads(line)for line in(out/'capacity-events.jsonl').read_text().splitlines()]
 require(capacity_events==v['capacity_events'],'complete native capacity event journal differs')
 require(v['native_capacity']==capacity.validate(calls,v['capacity_queries'],capacity_events,(out/'capacity.ram.bin').read_bytes(),8192),
  'derived native capacity report differs')
 at=len(prefix)+1;low_at=0
 for directory in dirs:
  require(at<len(calls)and calls[at]['entry']==hex(FIRST)and calls[at]['args']==[0x3000a100,0x30007a00],
   'native directory first call required')
  first=True;opened=False;cursor=None
  while True:
   require(at<len(calls)and low_at<len(lower),'incomplete native directory calls')
   c=calls[at];at+=1
   require(c['entry']==hex(FIRST if first else NEXT)and
    c['args']==([0x3000a100,0x30007a00]if first else[0x3000a100])and c['lower_start']==low_at,
    'directory failure/unknown call masquerades as clean traversal')
   cursor=validate_directory_call(c,lower[low_at:c['lower_end']],cursor)
   low_at=c['lower_end']
   if first:opened=c['return']==0
   first=False
   if c['return']==END:break
  closing=at<len(calls)and calls[at]['entry']==hex(CLOSE_DIR)
  require(not opened or closing,'opened native directory must close')
  if closing:
   require(calls[at]['args']==[0x3000a100]and calls[at]['return']==0,'native directory close failed');at+=1
 require(low_at==len(lower),'extra lower directory observations')
 stream=calls;# Parse every remaining original call, rather than filtering known entries.
 for f in files:
  row=disk_files[f['path']];require(f['EOF']and f['close']==0 and f['read_bytes']==row['bytes']and f['sha256']==row['sha256'],'file receipt differs')
  require(at<len(stream),'missing file open');c=stream[at];at+=1;fd=c['return']
  require(c['entry']==hex(OPEN)and c['args']==[0,0x30007a00,0,256]and fd<0x80000000,'native readonly open required')
  remaining=row['bytes']
  while remaining:
   n=min(8192,remaining);require(at<len(stream),'missing file read');c=stream[at];at+=1
   require(c['entry']==hex(READ)and c['args']==[fd,0x30008000,n] and c['return']==n,'complete bounded file read required');remaining-=n
  require(at+1<len(stream),'missing EOF/close');eof,close=stream[at:at+2];at+=2
  require(eof['entry']==hex(READ)and eof['args']==[fd,0x30008000,1] and eof['return']==0 and
   close['entry']==hex(CLOSE)and close['args']==[fd]and close['return']==0,'native EOF/close required')
 require(at==len(stream)-1 and stream[at]['entry']==hex(capacity.API),'final capacity call or native call closure differs')
 return v

def validate_completed(path):
 r,out=validate_request(path);monitor=json.loads((out.parent/'EXECUTOR-RESULT.json').read_text())
 require(monitor['schema']=='si34-inner-REL-executor-result/4-capacity'and monitor['passed']and monitor['returncode']==0 and
  monitor['outer_monitor_enforced']and monitor['post_run_inputs_readmitted']and monitor['request']==pin(path),
  'completed monitored executor required')
 require(monitor['process_group_terminated_and_leader_reaped']is True and
  monitor['RSS_scope']=='complete-worker-process-group','complete process group monitoring required')
 e=json.loads(checked(monitor['invocation']).read_text())
 require(e['schema']=='si34-inner-REL-execution/4-capacity'and e['request']==pin(path)and e['argv']==r['worker_argv']and
  e['environment']==r['environment']and e['budget']==BUDGET and type(e['monitor_pid'])is int and e['monitor_pid']>0,
  'execution provenance differs')
 require(e['process_group']=='worker-owned-session','worker session provenance differs')
 require(0<monitor['elapsed_seconds']<=345 and 0<monitor['peak_RSS_KiB']<=768*1024,'outer execution bounds differ')
 require(monitor['native_result']==pin(out/'RESULT.json'),'native result pin differs')
 require(monitor['invocation']==pin(out.parent/'EXECUTION.json'),'fixed outer invocation path required')
 complete_output_pins(monitor['output_files'],output_paths(out))
 return r,out,validate_worker_result(r,out),monitor

def run(path):
 start=time.monotonic()
 path=Path(path).resolve(strict=True);require(shutil.disk_usage(path.parent).free>=1400*1024**2,'prepare resource window')
 r,out=validate_request(path);require(not out.exists(),'new native output required')
 require(shutil.disk_usage(path.parent).free>=1200*1024**2,'execute resource window')
 execution=dict(schema='si34-inner-REL-execution/4-capacity',request=pin(path),argv=r['worker_argv'],environment=r['environment'],budget=BUDGET,monitor_pid=os.getpid(),process_group='worker-owned-session')
 with (path.parent/'EXECUTION.json').open('x')as f:f.write(json.dumps(execution,indent=2)+'\n')
 result=dict(schema='si34-inner-REL-executor-result/4-capacity',request=pin(path),invocation=pin(path.parent/'EXECUTION.json'),
  passed=False,outer_monitor_enforced=True,post_run_inputs_readmitted=False,
  RSS_scope='complete-worker-process-group',process_group_terminated_and_leader_reaped=False)
 process=None;peak=0
 try:
  with (path.parent/'worker.stdout').open('x')as stdout,(path.parent/'worker.stderr').open('x')as stderr:
   process=subprocess.Popen(r['worker_argv'],env=r['environment'],stdout=stdout,stderr=stderr,start_new_session=True)
   while True:
    peak=max(peak,group_rss(process.pid))
    require(time.monotonic()-start<=345,'host deadline');require(peak<=768*1024,'RSS budget')
    require(shutil.disk_usage(path.parent).free>=1050*1024**2,'running disk window')
    require(new_output_bytes(out)<=64<<20,'output budget')
    if process.poll()is not None:break
    time.sleep(.1)
  result['returncode']=process.returncode
  stop_group(process);result['process_group_terminated_and_leader_reaped']=True
  require(process.returncode==0,'worker failed')
  validate_worker_result(r,out);validate_request(path)
  complete_output_pins([pin(p)for p in output_paths(out)],output_paths(out))
  require(time.monotonic()-start<=345,'complete admission deadline')
  result.update(passed=True,post_run_inputs_readmitted=True,native_result=pin(out/'RESULT.json'))
 except BaseException as ex:result['error']=repr(ex)
 finally:
  if process is not None and not result['process_group_terminated_and_leader_reaped']:
   try:stop_group(process);result['process_group_terminated_and_leader_reaped']=True
   except BaseException as ex:result['passed']=False;result['process_group_cleanup_error']=repr(ex)
  elapsed=time.monotonic()-start
  if elapsed>345:result['passed']=False;result['error']='complete admission/cleanup deadline'
  result.update(elapsed_seconds=elapsed,peak_RSS_KiB=peak,
   output_files=[pin(p)for p in output_paths(out)if p.is_file()])
  (path.parent/'EXECUTOR-RESULT.json').write_text(json.dumps(result,indent=2)+'\n')
 print(json.dumps({k:result.get(k)for k in ('passed','error','elapsed_seconds','peak_RSS_KiB')}))
 return 0 if result['passed']else 1

if __name__=='__main__':
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--request',type=Path,required=True)
 p.add_argument('--execute-readonly-component',action='store_true',required=True);a=p.parse_args();raise SystemExit(run(a.request))
