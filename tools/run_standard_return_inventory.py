#!/usr/bin/env python3
"""Explicit, single monitored readonly original ARM outer inventory.

The default operation validates only. Execution additionally requires its own
flag and an exact root review. It does not copy NAND or resume an ordinary SNP.
"""
import argparse,fcntl,json,os,shutil,signal,stat,subprocess,sys,time
from pathlib import Path
from si34_standard_return_context import ROOT,WORK,check,pin,checked,read,context,recheck_context
from si34_standard_return_inventory import BOUNDS,ec_inventory,source_pins,exact_output_pins
from plan_standard_return_inventory import validate_plan

def environment():
 return {'PATH':str(WORK/'native-deps/bin')+':'+str(Path(sys.executable).parent)+':/usr/bin:/bin',
  'PYTHONPATH':str(WORK/'native-deps/python-deps')+':'+str(WORK/'native-deps/native-base/inputs/work/phoeNirvana-recovery-20261205/venv/lib/python3.13/site-packages'),
  'PYTHONNOUSERSITE':'1','PYTHONDONTWRITEBYTECODE':'1','PYTHONHASHSEED':'0','LANG':'C','LC_ALL':'C','TZ':'UTC'}

def safe_host():
 check(sys.flags.optimize==0 and not any(k in os.environ for k in
  ('LD_PRELOAD','LD_AUDIT','LD_LIBRARY_PATH','PYTHONOPTIMIZE','PYTHONSTARTUP')),
  'host optimization/injection forbidden')

def write(path,value):
 with path.open('x')as f:
  f.write(json.dumps(value,indent=2)+'\n');f.flush();os.fsync(f.fileno())

def output_pins(out):
 native=exact_output_pins(out/'native')
 return native+[pin(out/n)for n in ('EXECUTION.json','driver.stdout','driver.stderr')]

def exact_recorded_outputs(recorded,out):
 expected=output_pins(out)
 check(type(recorded)is list and len(recorded)==len(expected)and
  len({x['path']for x in recorded})==len(expected)and
  {x['path']:x for x in recorded}=={x['path']:x for x in expected},
  'complete unique monitor/native output pins required')
 return expected

def review(path,plan_path):
 r=read(path)
 check(r==dict(schema='si34-standard-return-inventory-root-review/1',plan=pin(plan_path),
  approved_readonly_inventory=True,only_one_execution=True,physical_execution=False),
  'exact independent root review required')
 return pin(path)

def stat_identity(s):
 return {k:getattr(s,k)for k in ('st_dev','st_ino','st_mode','st_nlink','st_size','st_mtime_ns','st_ctime_ns')}

def group_rss(pgid):
 total=0
 for p in Path('/proc').glob('[0-9]*'):
  try:
   raw=(p/'stat').read_text();fields=raw[raw.rindex(')')+2:].split()
   if int(fields[2])==pgid:
    lines=(p/'status').read_text().splitlines()
    total+=next((int(x.split()[1])for x in lines if x.startswith('VmRSS:')),0)
  except (FileNotFoundError,ProcessLookupError):pass
 return total

def output_size(out):
 size=0
 for p in out.rglob('*'):
  check(not p.is_symlink(),'output symlink forbidden')
  if p.is_file():size+=p.stat().st_size
 return size

def stop_group(proc):
 # Kill the whole session group even if its leader exited with children alive.
 # A failure/interruption in TERM or its wait must not bypass KILL/reap.
 # Preserve every unexpected cleanup failure rather than claiming success.
 errors=[]
 for sig in (signal.SIGTERM,signal.SIGKILL):
  try:os.killpg(proc.pid,sig)
  except ProcessLookupError:pass
  except BaseException as error:errors.append(error)
  try:proc.wait(timeout=3)
  except subprocess.TimeoutExpired as error:
   if sig==signal.SIGKILL:errors.append(error)
  except BaseException as error:errors.append(error)
 if errors:raise RuntimeError('owned process group cleanup failed: '+repr(errors))

def monitor(command,out,env):
 start=time.monotonic();proc=None;peak=0;forced=None;rc=None
 try:
  with(out/'driver.stdout').open('xb')as stdout,(out/'driver.stderr').open('xb')as stderr:
   proc=subprocess.Popen(command,cwd=ROOT,env=env,stdout=stdout,stderr=stderr,start_new_session=True)
   while True:
    peak=max(peak,group_rss(proc.pid))
    if peak>BOUNDS['maximum_RSS_MiB']*1024:forced='process group RSS bound'
    if time.monotonic()-start>BOUNDS['external_wall_seconds']:forced='external wall bound'
    if shutil.disk_usage(out).free<BOUNDS['running_free_MiB']*1024**2:forced='remaining disk bound'
    if output_size(out)>BOUNDS['maximum_new_output_MiB']*1024**2:forced='output byte bound'
    rc=proc.poll()
    if forced or rc is not None:break
    time.sleep(.2)
   if forced:stop_group(proc);rc=proc.returncode
   else:rc=proc.wait(timeout=3)
 finally:
  if proc is not None:stop_group(proc)
 return dict(returncode=rc,forced_stop=forced,process_wall_seconds=time.monotonic()-start,
  peak_process_group_RSS_KiB=peak,process_group_terminated_and_leader_reaped=True)

def process_checks(p):
 check(set(p)=={'returncode','forced_stop','process_wall_seconds','peak_process_group_RSS_KiB',
  'process_group_terminated_and_leader_reaped'}and p['returncode']==0 and p['forced_stop']is None and
  0<p['process_wall_seconds']<=BOUNDS['external_wall_seconds']and
  0<p['peak_process_group_RSS_KiB']<=BOUNDS['maximum_RSS_MiB']*1024 and
  p['process_group_terminated_and_leader_reaped']is True,'complete monitored process required')

def execution_value(plan_path,p,root_review):
 return dict(schema='si34-standard-return-inventory-execution/1',plan=pin(plan_path),root_review=root_review,
  command=p['native_command'],environment=environment(),cwd=str(ROOT),python=pin(sys.executable),
  source_NAND=p['source_pair']['NAND'],bounds=BOUNDS,sources=source_pins(),
  snapshot_resumed=False,NAND_copied=False,physical_execution=False)

def validate_completed(path):
 safe_host();path=Path(path).resolve(strict=True);out=path.parent;r=read(path)
 check(path==out/'RESULT.json'and r['schema']=='si34-standard-return-inventory-result/1'and
  r['passed']is True and not(out/'FAILURE.json').exists(),'successful final inventory receipt required')
 p=validate_plan(checked(r['plan']));check(out==Path(p['output']),'monitor result directory differs')
 reviewed=review(checked(r['root_review']),checked(r['plan']))
 e=read(out/'EXECUTION.json');check(e==execution_value(checked(r['plan']),p,reviewed),'monitor execution roles differ')
 check(r['execution']==pin(out/'EXECUTION.json')and r['parent']==p['parent']and
  r['source_NAND_before']==r['source_NAND_after']==p['source_pair']['NAND']and
  r['source_stat_before']==r['source_stat_after']and r['source_readonly']is True and
  r['NAND_copied']is False and r['snapshot_resumed']is False and r['physical_execution']is False,
  'readonly input and scope closure differs')
 process_checks(r['process']);exact_recorded_outputs(r['output_pins'],out)
 ctx=context(checked(p['session']));rows,proof=ec_inventory(ctx,out/'native/RESULT.json',p['source_pair']['NAND'])
 check(r['independent_native_checks']==proof,'native evidence differs');recheck_context(ctx)
 return p,rows,r

def run(plan_path,root_review):
 safe_host();plan_path=Path(plan_path).resolve(strict=True)
 check(shutil.disk_usage(plan_path.parent).free>=BOUNDS['prepare_free_MiB']*1024**2,'original readmission space gate')
 p=validate_plan(plan_path);out=Path(p['output']);rp=review(root_review,plan_path)
 check({x.name for x in out.iterdir()}=={'PLAN.json'},'unused output directory required')
 source=checked(p['source_pair']['NAND']);fd=None
 try:
  fd=os.open(source,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK);fcntl.flock(fd,fcntl.LOCK_SH|fcntl.LOCK_NB)
  before=os.fstat(fd);check(stat.S_ISREG(before.st_mode)and not before.st_mode&0o222,'readonly regular NAND required')
  check(pin(source)==p['source_pair']['NAND'],'source NAND changed before execution')
  check(shutil.disk_usage(out).free>=BOUNDS['start_free_MiB']*1024**2,'original execution space gate')
  execution=execution_value(plan_path,p,rp);write(out/'EXECUTION.json',execution)
  process=monitor(p['native_command'],out,environment());process_checks(process)
  check(pin(plan_path)==execution['plan']and review(root_review,plan_path)==rp,'plan/review changed during execution')
  check(validate_plan(plan_path)==p,'source plan changed during execution')
  after=os.fstat(fd);check(stat_identity(before)==stat_identity(after)==stat_identity(source.stat()),'source identity changed')
  source_after=pin(source);check(source_after==p['source_pair']['NAND'],'source NAND bytes changed')
  ctx=context(checked(p['session']));rows,proof=ec_inventory(ctx,out/'native/RESULT.json',source_after)
  check(output_size(out)<=BOUNDS['maximum_new_output_MiB']*1024**2,'final output byte bound')
  outputs=output_pins(out);recheck_context(ctx)
  record=dict(schema='si34-standard-return-inventory-result/1',passed=True,plan=pin(plan_path),root_review=rp,
   execution=pin(out/'EXECUTION.json'),parent=p['parent'],source_NAND_before=p['source_pair']['NAND'],
   source_NAND_after=source_after,source_stat_before=stat_identity(before),source_stat_after=stat_identity(after),
   source_readonly=True,process=process,output_pins=outputs,independent_native_checks=proof,
   NAND_copied=False,snapshot_resumed=False,physical_execution=False,
   ordinary_UI_or_inner_filesystem_qualification=False,original_baseline_verdict_unchanged=True,
   entry_count=len(rows),final_source_observation_is_not_a_hostile_writer_atomic_snapshot=True)
  write(out/'RESULT.json',record);return pin(out/'RESULT.json')
 except BaseException as error:
  if not(out/'FAILURE.json').exists():
   write(out/'FAILURE.json',dict(schema='si34-standard-return-inventory-failure/1',passed=False,
    plan=pin(plan_path),error_type=type(error).__name__,error=str(error),guest_success_asserted=False))
  raise
 finally:
  if fd is not None:os.close(fd)

if __name__=='__main__':
 a=argparse.ArgumentParser(description=__doc__);a.add_argument('--plan',type=Path,required=True)
 a.add_argument('--root-review',type=Path);a.add_argument('--execute-readonly-inventory',action='store_true');v=a.parse_args()
 if v.execute_readonly_inventory:
  check(v.root_review is not None,'root review is required for explicit execution');answer=run(v.plan,v.root_review)
 else:validate_plan(v.plan);answer=dict(validated=pin(v.plan),guest_executed=False)
 print(json.dumps(answer))
