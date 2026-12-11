#!/usr/bin/env python3
"""Prepare a separate readonly stdio leaf derivation. This tool never runs ARM."""
import argparse
import difflib
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

ROOT=Path(__file__).resolve().parents[1]
WORK=ROOT.parent
MONITOR=WORK/'phoe-sample-monitor-fix/tools/run_si34_sample_logical.py'
REQUEST=WORK/'recovery/sample-logical-monitor-r2/REQUEST.json'
REQUEST_SHA='e4027f521adbc2b57bde0509d855c0fc66491324d11f591ae1e5f02de7b54c01'
MONITOR_COMMIT='2e1cafeb3245f65eff96ee16360d2e267023eee1'
HARNESS_SHA='d229ad5204f2900dd27d0dd73b6e6e3d4d3c16abc2637fe7632c813e18df8077'

def require(value,message):
    if not value:raise ValueError(message)

def pin(path):
    p=Path(path).absolute()
    with p.open('rb')as f:sha=hashlib.file_digest(f,'sha256').hexdigest()
    return dict(path=str(p),bytes=p.stat().st_size,sha256=sha)

def read(path):return json.loads(Path(path).read_text())

def checked(row):
    require(type(row)is dict and set(row)=={'path','bytes','sha256'} and type(row['bytes'])is int and
            pin(row['path'])==row,'exact file pin differs')
    return Path(row['path'])

def write(path,value):
    with Path(path).open('x')as f:json.dump(value,f,indent=2);f.write('\n')

def derive(original):
    require(hashlib.sha256(original.encode()).hexdigest()==HARNESS_SHA,'exact e268 derived parent source required')
    old_arg="cli=ap.parse_args();R=cli.historical_root.resolve(strict=True);O=cli.output.resolve();O.mkdir(parents=True,exist_ok=False)"
    replacements=[
      (old_arg,"cli=ap.parse_args()\nif cli.create or cli.fail_first_read or sys.flags.optimize or os.environ.get('SI2_RESOURCE_CREATE')!='0' or os.environ.get('SI2_RESOURCE_READONLY')!='1':raise RuntimeError('readonly unoptimized real-I/O leaf only')\nR=cli.historical_root.resolve(strict=True);O=cli.output.resolve();O.mkdir(parents=True,exist_ok=False)"),
      ('from si2_strict_backend import LogicalBlock',
       "from si2_strict_backend import LogicalBlock\nsys.path.insert(0,"+repr(str(ROOT/'tools'))+")\nfrom si34_sample_copy_leaf import OBSERVE,FORBIDDEN,run_leaf,validate_leaf"),
      ('  LAST_STATE=state',"  LAST_STATE=state\n  state['leaf_entry_hits']=collections.Counter();state['leaf_forbidden_hits']=collections.Counter();state['leaf_backend_mutations']=[]"),
      ("UNKNOWN={0x1042a31c:","UNKNOWN={0x103a7c6c:'original semaphore-information requires a real initialized guest SEM object; host-only semaphore dictionary does not provide it',0x1042a31c:"),
      ('   try:\n    if pc==0x103a3948:',"   try:\n    if pc in OBSERVE:state['leaf_entry_hits'][hex(pc)]+=1\n    if pc in FORBIDDEN:\n     state['leaf_forbidden_hits'][hex(pc)]+=1;raise RuntimeError('forbidden copy/init/format entry '+hex(pc))\n    if pc==0x103a3948:"),
      ('     op,lba,count,buf=[uc.reg_read(r)for r in REGS]',"     op,lba,count,buf=[uc.reg_read(r)for r in REGS]\n     if op in (2,4):\n      state['leaf_backend_mutations'].append(dict(op=op,lba=lba,count=count));raise RuntimeError('readonly leaf mutation attempt')"),
      ('  def invalid(uc,access,a,n,value,data):',"  for pc in sorted(set(OBSERVE+FORBIDDEN)):u.hook_add(UC_HOOK_CODE,hook,begin=pc,end=pc)\n  def invalid(uc,access,a,n,value,data):"),
      ("   instr_start=state['instruction_entries']-state['host_intercepts'];t=time.monotonic();err=None;trace_start=len(state['trace']);transport_before=state['transport'].copy();generation_before=db.generation",
       "   abi_entry={'SP':u.reg_read(UC_ARM_REG_SP),'CPSR':u.reg_read(UC_ARM_REG_CPSR),'r4_r11':[u.reg_read(r)for r in SAVED],'r0_r3':[u.reg_read(r)for r in REGS]}\n   instr_start=state['instruction_entries']-state['host_intercepts'];t=time.monotonic();err=None;trace_start=len(state['trace']);transport_before=state['transport'].copy();generation_before=db.generation"),
      ("   rec.update({'ARM_instructions':", "   rec.update(ABI_entry=abi_entry,ABI_exit={'SP':u.reg_read(UC_ARM_REG_SP),'CPSR':u.reg_read(UC_ARM_REG_CPSR),'r4_r11':[u.reg_read(r)for r in SAVED]})\n   rec.update({'ARM_instructions':"),
      ("  state['model_pool_live_allocations']={hex(k):v for k,v in pool_allocations.items()};state['active_model_lock']=hex(active_lock)if active_lock else None",
       "  if state['error']is None and len(state['native_members'])==4 and all(x['passed']for x in state['native_members']):run_leaf(u,call,state,raw)\n  state['model_pool_live_allocations']={hex(k):v for k,v in pool_allocations.items()};state['active_model_lock']=hex(active_lock)if active_lock else None"),
      (" result['pass']=bool(result['pass']and result['runtime_oracle_inputs_unchanged'])",
       " result['logical_backing_before']=source_before;result['logical_backing_after']=pin(cli.logical_volume)\n try:result['leaf_validation']=validate_leaf(result,raw)\n except BaseException as error:result['leaf_validation_error']=repr(error)\n result['pass']=bool(result['pass']and result['runtime_oracle_inputs_unchanged']and result['logical_backing_before']==result['logical_backing_after']and result.get('sample_copy_leaf',{}).get('passed')is True and not result.get('leaf_validation_error')and not result['leaf_backend_mutations']and not result['leaf_forbidden_hits'])"),
    ]
    derived=original
    for old,new in replacements:
        require(derived.count(old)==1,'unique parent derivation anchor required: '+old[:80])
        derived=derived.replace(old,new)
    compile(derived,'sample-copy-leaf-harness.py','exec') # Syntax only; no module executes.
    return derived,''.join(difflib.unified_diff(original.splitlines(True),derived.splitlines(True),
        fromfile='frozen-e268/strict-resource-harness.py',tofile='new-leaf/sample-copy-leaf-harness.py'))

def parent_request():
    require(sys.flags.optimize==0 and not any(k in os.environ for k in
        ('LD_PRELOAD','LD_AUDIT','LD_LIBRARY_PATH','PYTHONOPTIMIZE','PYTHONSTARTUP')),
        'unoptimized host without loader injection required')
    require(pin(REQUEST)['sha256']==REQUEST_SHA,'exact original e402 request required')
    r=read(REQUEST);require(pin(MONITOR)==r['source'],'frozen monitor source differs')
    require(subprocess.check_output(['git','-C',str(MONITOR.parent.parent),'rev-parse','HEAD'],text=True).strip()==MONITOR_COMMIT and
            not subprocess.check_output(['git','-C',str(MONITOR.parent.parent),'status','--porcelain'],text=True),'frozen parent tree differs')
    require(str(sys.executable)==r['python']['interpreter']['path'],'exact original Python path required')
    for row in r['protected_inputs']+r['original_derived_files']:checked(row)
    return r

def prepare(directory,*,draft=False):
    directory=Path(directory).absolute();require(not directory.exists() and not directory.is_symlink(),'new output only')
    r=parent_request();parent_validation=None;volume=None
    if not draft:
        # Fixed frozen validator, no arbitrary Python/module argument and no execute flag.
        command=[r['python']['interpreter']['path'],str(MONITOR),'--request',str(REQUEST),'--validate-completed']
        child=subprocess.run(command,env=r['environment'],cwd=r['cwd'],capture_output=True,text=True,timeout=60)
        require(child.returncode==0,'completed e402 validation required: '+child.stderr[-2000:])
        result_path=Path(r['monitor_output'])/'RESULT.json';result=read(result_path)
        volume=result['native_validation']['new_volume'];checked(volume)
        parent_validation=dict(command=command,returncode=child.returncode,stdout=child.stdout,stderr=child.stderr,
                               parent_RESULT=pin(result_path),parent_EXECUTION=pin(Path(r['monitor_output'])/'EXECUTION.json'))
    source=next(x for x in r['original_derived_files']if Path(x['path']).name=='strict-resource-harness.py')
    backend=next(x for x in r['original_derived_files']if Path(x['path']).name=='si2_strict_backend.py')
    original=checked(source).read_text();derived,diff=derive(original)
    directory.mkdir(parents=False,exist_ok=False)
    (directory/'sample-copy-leaf-harness.py').write_text(derived)
    (directory/'reference-to-leaf.diff').write_text(diff)
    (directory/'si2_strict_backend.py').write_bytes(checked(backend).read_bytes())
    request=dict(schema='si34-original-sample-copy-leaf-preparation/1',draft=draft,
        original_request=pin(REQUEST),original_monitor=pin(MONITOR),parent_completed_validation=parent_validation,
        logical_backing=volume,read_only_shared_parent=True,no_volume_copy=True,
        sources=[pin(ROOT/'tools'/name)for name in ('prepare_si34_sample_copy_leaf.py','si34_sample_copy_leaf.py','prepare_si34_sample_copy_contract.py')],
        derived=[pin(directory/name)for name in ('sample-copy-leaf-harness.py','si2_strict_backend.py','reference-to-leaf.diff')],
        original_harness=source,original_backend=backend,original_inputs=r['protected_inputs'],oracle=r['oracle_proof'],
        prerequisites=['actual e402 complete create/reopen and frozen parent full validation',
                       'original semaphore-information 0x103a7c6c remains an explicit STOP until guest SEM object lifecycle is supported by native code',
                       'new separately reviewed process-group monitor/request with fixed outputs, source and interpreter closure'],
        unresolved_native_dependencies=[dict(entry=0x103a7c6c,behavior='STOP_UNMODELED_OS_SERVICE',
            reason='original fgetc lock invokes semaphore-information; existing fixture does not initialize native guest SEM object')],
        normal_leaf_completion_supported_by_current_fixture=False,
        environment={**r['environment'],'SI2_RESOURCE_CREATE':'0','SI2_RESOURCE_READONLY':'1'},
        per_call_instruction_limit=300000000,per_call_microseconds=20000000,
        bounded_fixture='original ZIP/VFS/REL + existing single-task, allocator, semaphore and uncontended-lock model',
        bounds=r['bounds'],execution_admitted=False,ARM_executed=False,full_copy_initialization=False,
        native_LF_EOF_not_yet_observed=True,real_IO_error_test_not_requested=True,production_samples_retained=True,
        parent_plan_unchanged=True)
    if volume:
        argv=r['argv'];ref=Path(argv[argv.index('--reference')+1])
        request['future_worker_argv']=[r['python']['interpreter']['path'],str(directory/'sample-copy-leaf-harness.py'),
            '--historical-root',str(WORK),'--elf',str(ref/'logical_adapter.elf'),'--logical-volume',volume['path'],
            '--resources',argv[argv.index('--resources')+1],'--output',str(directory/'native'),'--run-dir',str(directory/'work')]
        request['environment']['SI2_RESOURCE_UUID']=read(Path(r['worker_output'])/'reopen/RESULT.json')['media_after']['uuid']
    require(parent_request()==r,'parent inputs changed during preparation')
    write(directory/'PREPARATION.json',request)
    return pin(directory/'PREPARATION.json')

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--directory',type=Path,required=True)
    p.add_argument('--draft-only',action='store_true',help='derive small sources only; no real parent/volume claim')
    args=p.parse_args();print(json.dumps(prepare(args.directory,draft=args.draft_only)))
