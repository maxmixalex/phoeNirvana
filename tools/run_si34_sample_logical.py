#!/usr/bin/env python3
"""Bounded host monitor for one exact frozen experimental logical component.

Default preparation/validation is host-only. Explicit execution creates only
the new logical test output; it has no old volume or NAND input.
"""
import argparse
import errno
import gzip
import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import stat
import subprocess
import sys
import time

ROOT=Path(__file__).resolve().parents[1]
WORK=ROOT.parent
FROZEN=WORK/'phoe-sample-oracle'
COMMIT='e2680c0db7812f2eb56a0fe2b69389f814d376a9'
PLAN=WORK/'recovery/sample-oracle-r1/REGRESSION-PLAN.json'
PLAN_SHA='3bdd294b16379963c265fe7cbcba1a7798f36aa22db8ab5d8ccbefde1f2a692e'
PREDECESSOR_REQUEST=WORK/'recovery/sample-logical-monitor-r2/REQUEST.json'
PREDECESSOR_REQUEST_SHA='e4027f521adbc2b57bde0509d855c0fc66491324d11f591ae1e5f02de7b54c01'
PREDECESSOR_RESULT=WORK/'recovery/sample-logical-monitor-r2/execution/RESULT.json'
PREDECESSOR_RESULT_SHA='370548301d2cbc1e532b9ea37091a612ebf30e5f770520914412e5627deada0d'
NEW_WORKER=WORK/'recovery/sample-oracle-native-r2'
OUTPUT_ACCOUNTING='Live size is sampled, not a hard continuous peak; only ENOENT is tolerated while traversing active outputs. Final fixed roles, size, pins and trace closure stay strict.'
BOUNDS=dict(prepare_free_MiB=1400,start_free_MiB=1200,running_free_MiB=1050,
            maximum_RSS_MiB=768,maximum_new_output_MiB=128,external_wall_seconds=930,
            original_builder_wall_seconds=900)
WORKER_ROLES=('API-COMPATIBILITY.json','CHECKPOINT-PLAN.json','PLAN.json','RUNTIME-ORACLES.json',
    'RUN-RESULT.json','strict-resource-harness.py','si2_strict_backend.py','reference-to-strict.diff',
    'resources.sqlite','create.log','reopen.log','create/RESULT.json','create/logical-trace.jsonl.gz',
    'create/call-journal.jsonl','reopen/RESULT.json','reopen/logical-trace.jsonl.gz','reopen/call-journal.jsonl')
MONITOR_ROLES=('EXECUTION.json','builder.stdout','builder.stderr')

def check(value,message):
    if not value:raise ValueError(message)

def pin(path):
    p=Path(path).absolute()
    with p.open('rb')as f:sha=hashlib.file_digest(f,'sha256').hexdigest()
    return dict(path=str(p),bytes=p.stat().st_size,sha256=sha)

def checked(row):
    check(set(row)=={'path','bytes','sha256'}and type(row['bytes'])is int and
          isinstance(row['path'],str)and isinstance(row['sha256'],str),'exact typed pin required')
    check(pin(row['path'])==row,'pinned input changed: '+row['path']);return Path(row['path'])

def read(path):return json.loads(Path(path).read_text())

def write(path,value):
    with Path(path).open('x')as f:
        f.write(json.dumps(value,indent=2)+'\n');f.flush();os.fsync(f.fileno())

def safe_host():
    check(sys.flags.optimize==0 and not any(k in os.environ for k in
        ('LD_PRELOAD','LD_AUDIT','LD_LIBRARY_PATH','PYTHONOPTIMIZE','PYTHONSTARTUP')),
        'unoptimized host without loader injection required')

def environment():
    return dict(PATH=str(WORK/'native-deps/bin')+':'+str(Path(sys.executable).parent)+':/usr/bin:/bin',
        PYTHONPATH=str(WORK/'native-deps/python-deps')+':'+str(WORK/'native-deps/native-base/inputs/work/phoeNirvana-recovery-20261205/venv/lib/python3.13/site-packages'),
        PYTHONNOUSERSITE='1',PYTHONDONTWRITEBYTECODE='1',PYTHONHASHSEED='0',LANG='C',LC_ALL='C',TZ='UTC')

def python_identity():
    import unicorn,elftools
    roots=[Path(unicorn.__file__).resolve().parent,Path(elftools.__file__).resolve().parent]
    files=sorted(p for root in roots for p in root.rglob('*') if p.is_file()and
                 (p.suffix=='.py'or'.so'in p.name)and'__pycache__'not in p.parts)
    return dict(interpreter=pin(sys.executable),resolved_interpreter=str(Path(sys.executable).resolve()),
        optimization=sys.flags.optimize,unicorn_version=unicorn.__version__,elftools_version=elftools.__version__,
        module_roots=list(map(str,roots)),files=[pin(p)for p in files])

def frozen_inputs():
    safe_host();check(pin(PLAN)['sha256']==PLAN_SHA,'exact original regression plan required')
    old=read(PLAN);prepared=read(checked(old['prepared_host_plan']))
    check(subprocess.check_output(['git','-C',str(FROZEN),'rev-parse','HEAD'],text=True).strip()==COMMIT,
          'frozen source commit differs')
    check(not subprocess.check_output(['git','-C',str(FROZEN),'status','--porcelain'],text=True),'frozen tree not clean')
    for row in prepared['inputs']+prepared['derived_files']:checked(row)
    check(prepared['runtime_oracle_proof']==old['oracle_proof'],'oracle source proof differs')
    sys.path.insert(0,str(FROZEN/'tools'))
    from lean.runtime_oracles import check_proof
    check_proof(old['oracle_proof'])
    argv=old['next_logical_ARM']['argv']
    check(argv[1]==str(FROZEN/'tools/rebuild_si2_resource_volume.py')and
          argv[argv.index('--model-sectors')+1]=='8192'and argv[argv.index('--wall-seconds')+1]=='900'and
          '--experimental-empty-copy-list'in argv and '--prepare-only'not in argv,'exact experimental command required')
    check(str(Path(argv[0]).resolve())==str(Path(sys.executable).resolve()),'request interpreter differs')
    return old,prepared

def request_value(path):
    path=Path(path).absolute();old,prepared=frozen_inputs()
    check(WORK/'recovery'in path.parents,'request must be a new recovery record')
    command,relocation=successor_command(old['next_logical_ARM']['argv'])
    return dict(schema='si34-experimental-logical-monitored-request/2',request_path=str(path),
        frozen_commit=COMMIT,original_plan=pin(PLAN),original_preparation=old['prepared_host_plan'],
        argv=command,original_argv=old['next_logical_ARM']['argv'],output_relocation=relocation,
        predecessor_failed_request=pin(PREDECESSOR_REQUEST),predecessor_failed_result=pin(PREDECESSOR_RESULT),
        live_output_accounting=OUTPUT_ACCOUNTING,cwd=str(FROZEN),environment=environment(),bounds=BOUNDS,
        python=python_identity(),source=pin(__file__),protected_inputs=prepared['inputs'],
        original_derived_files=prepared['derived_files'],oracle_proof=old['oracle_proof'],
        required_worker_output_roles=list(WORKER_ROLES),required_monitor_output_roles=list(MONITOR_ROLES),
        worker_output=str(NEW_WORKER),
        monitor_output=str(path.parent/'execution'),
        execution_requires_explicit_flag=True,old_volume_or_NAND_input=False,
        child_process_group='builder owns new session; existing subprocess.run children inherit group',
        original_instruction_and_call_time_limits_unchanged=True,first_copy_or_GUI_qualification=False)

def successor_command(original):
    check(pin(PREDECESSOR_REQUEST)['sha256']==PREDECESSOR_REQUEST_SHA and
          pin(PREDECESSOR_RESULT)['sha256']==PREDECESSOR_RESULT_SHA,'exact preserved first failed attempt required')
    request=read(PREDECESSOR_REQUEST);result=read(PREDECESSOR_RESULT)
    check(result['passed']is False and result['request']==pin(PREDECESSOR_REQUEST) and
          result['process']['forced_stop']['type']=='FileNotFoundError','original ENOENT failure is not a successful parent')
    check(original==request['argv'] and original.count('--directory')==1,'immutable original argv required')
    index=original.index('--directory')+1;old=original[index]
    check(old==str(WORK/'recovery/sample-oracle-native-r1'),'original failed output role differs')
    command=original.copy();command[index]=str(NEW_WORKER)
    return command,dict(index=index,old=old,new=str(NEW_WORKER),only_worker_output_path_changes=True,
                        old_partial_volume_not_opened_or_reused=True)

def validate_request(path):
    p=Path(path).resolve(strict=True);r=read(p)
    check(json.dumps(r,sort_keys=True)==json.dumps(request_value(p),sort_keys=True),
          'complete request roles/command/environment/bounds differ')
    return r

def safe_new(path):
    p=Path(path).absolute()
    check(not p.exists()and not p.is_symlink(),'new output required: '+str(p))
    for parent in p.parents:check(not parent.is_symlink(),'output ancestor symlink')
    check(p.parent.is_dir(),'output parent required')

def prepare(path):
    path=Path(path).absolute();safe_new(path)
    r=request_value(path);safe_new(r['worker_output']);safe_new(r['monitor_output']);write(path,r)
    return dict(request=pin(path),host_only=True,ARM_executed=False,new_volume=False)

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

def output_files(roots):
    rows=[]
    for root in roots:
        root=Path(root)
        check(not root.is_symlink(),'output symlink')
        if not root.exists():continue
        for p in root.rglob('*'):
            check(not p.is_symlink(),'output symlink')
            check(p.is_file()or p.is_dir(),'output special file')
            if p.is_file():rows.append(p)
    return sorted(rows)

def output_size(roots):return sum(p.stat().st_size for p in output_files(roots))

def sampled_output_size(roots):
    """Active-output sample; missing transient files count zero, all other errors fail.

    A SQLite transaction may delete its journal after directory enumeration.
    Use one lstat per entry so absence is distinct from a special-file error.
    The strict final output_size()/exact_outputs() paths are unchanged.
    """
    def visit(path):
        try:
            info=path.lstat()
            check(not stat.S_ISLNK(info.st_mode),'output symlink')
            check(stat.S_ISREG(info.st_mode)or stat.S_ISDIR(info.st_mode),'output special file')
            if stat.S_ISREG(info.st_mode):return info.st_size
            return sum(visit(child)for child in path.iterdir())
        except OSError as error:
            if error.errno==errno.ENOENT:return 0
            raise
    return sum(visit(Path(root))for root in roots)

def exact_outputs(out,worker):
    expected=sorted([Path(out)/name for name in MONITOR_ROLES]+[Path(worker)/name for name in WORKER_ROLES])
    actual=[p for p in output_files([out,worker])if p!=Path(out)/'RESULT.json']
    check(actual==expected,'fixed complete output roles required; missing or extra output')
    return [pin(p)for p in expected]

def jsonlines(path,compressed=False):
    opener=gzip.open if compressed else open
    total=0
    with opener(path,'rb')as f:
        while True:
            line=f.readline((1<<20)+1)
            if not line:break
            total+=len(line)
            check(len(line)<=1<<20 and total<=128<<20 and line.endswith(b'\n'),'bounded complete JSONL lines required')
            yield json.loads(line)

def trace_closure(directory,result,readonly):
    calls=result['calls'];n=result['trace_events']
    check(type(n)is int and n>=0 and calls,'typed trace count and calls required')
    check(json.dumps(list(jsonlines(directory/'call-journal.jsonl')),sort_keys=True)==json.dumps(calls,sort_keys=True),
          'complete original call journal differs')
    previous=0;boundaries={0,n}
    for c in calls:
        a,b=c['trace_start'],c['trace_end']
        check(type(a)is int and type(b)is int and 0<=a<=b<=n and a==previous,'call trace interval is not contiguous/in range')
        check(type(c['generation_before'])is int and type(c['generation_after'])is int,'typed call generations required')
        boundaries.update((a,b));previous=b
    check(previous==n,'calls do not cover the complete trace')
    generation=result['generation_before'];at={0:generation};count=0
    check(type(generation)is int and generation>=0,'typed initial generation required')
    for row in jsonlines(directory/'logical-trace.jsonl.gz',True):
        count+=1;check(count<=n,'trace exceeds recorded count');op=row['op'];check(op in ('read','write','discard','sync'),'unknown logical operation')
        check(not readonly or op in ('read','sync'),'readonly reopen mutation')
        expected={'op','generation'}
        if op!='sync':
            expected|={'lba','count'}
            check(type(row['lba'])is int and type(row['count'])is int and 0<=row['lba'] and
                  0<row['count'] and row['lba']+row['count']<=8192,'logical range differs')
        if op in ('read','write'):
            expected.add('sha256');check(isinstance(row['sha256'],str)and len(row['sha256'])==64 and
                all(c in '0123456789abcdef'for c in row['sha256']),'logical digest required')
        check(set(row)==expected and type(row['generation'])is int,'exact typed logical event required')
        if op in ('write','discard'):generation+=1
        check(row['generation']==generation,'logical generation transition differs')
        if count in boundaries:at[count]=generation
    check(count==n and generation==result['generation_after'],'trace count/final generation differs')
    for c in calls:
        check(c['generation_before']==at[c['trace_start']]and c['generation_after']==at[c['trace_end']],
              'call generations differ from its complete trace interval')
    return dict(trace=pin(directory/'logical-trace.jsonl.gz'),journal=pin(directory/'call-journal.jsonl'),
        trace_events=count,calls=len(calls),intervals_contiguous_and_complete=True,readonly=readonly,
        initial_generation=result['generation_before'],final_generation=generation)

def stop_group(proc):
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

def monitor(command,out,worker,env):
    start=time.monotonic();proc=None
    result=dict(returncode=None,forced_stop=None,peak_process_group_RSS_KiB=0,
                process_group_signalled_and_leader_reaped=False,peak_sampled_new_output_bytes=0,
                output_accounting=OUTPUT_ACCOUNTING)
    try:
        with(out/'builder.stdout').open('xb')as stdout,(out/'builder.stderr').open('xb')as stderr:
            proc=subprocess.Popen(command,cwd=FROZEN,env=env,stdout=stdout,stderr=stderr,start_new_session=True)
            while True:
                result['peak_process_group_RSS_KiB']=max(result['peak_process_group_RSS_KiB'],group_rss(proc.pid))
                check(result['peak_process_group_RSS_KiB']<=BOUNDS['maximum_RSS_MiB']*1024,'process group RSS bound')
                check(time.monotonic()-start<=BOUNDS['external_wall_seconds'],'external wall bound')
                check(shutil.disk_usage(out).free>=BOUNDS['running_free_MiB']*1024**2,'running disk bound')
                sample=sampled_output_size([out,worker])
                result['peak_sampled_new_output_bytes']=max(result['peak_sampled_new_output_bytes'],sample)
                check(sample<=BOUNDS['maximum_new_output_MiB']*1024**2,'sampled output byte bound')
                if proc.poll()is not None:break
                time.sleep(.1)
            result['returncode']=proc.wait(timeout=3)
    except BaseException as error:
        result['forced_stop']=dict(type=type(error).__name__,message=str(error))
    finally:
        if proc is not None:
            try:stop_group(proc);result['process_group_signalled_and_leader_reaped']=True
            except BaseException as error:result['cleanup_error']=repr(error)
            result['returncode']=proc.returncode
        result['process_wall_seconds']=time.monotonic()-start
        if result['process_wall_seconds']>BOUNDS['external_wall_seconds']:
            result['forced_stop']=dict(type='TimeoutError',message='complete process/cleanup wall bound')
    return result

def check_process(p):
    check(type(p['returncode'])is int and p['returncode']==0 and p['forced_stop']is None and not p.get('cleanup_error')and
          p['process_group_signalled_and_leader_reaped']is True and
          type(p['peak_process_group_RSS_KiB'])is int and type(p['process_wall_seconds'])in (int,float)and
          0<p['peak_process_group_RSS_KiB']<=BOUNDS['maximum_RSS_MiB']*1024 and
          0<p['process_wall_seconds']<=BOUNDS['external_wall_seconds'] and p['output_accounting']==OUTPUT_ACCOUNTING and
          type(p['peak_sampled_new_output_bytes'])is int and
          0<=p['peak_sampled_new_output_bytes']<=BOUNDS['maximum_new_output_MiB']*1024**2,
          'monitored process did not complete successfully')

def native_results(r):
    old=read(PLAN);prepared=read(checked(r['original_preparation']));out=Path(r['worker_output'])
    exact_outputs(Path(r['monitor_output']),out)
    p=read(out/'PLAN.json');v=read(out/'RUN-RESULT.json')
    check(p['inputs']==v['original_inputs']==r['protected_inputs']and
          p['runtime_oracle_proof']==r['oracle_proof']and p['expected_files']==prepared['expected_files'],
          'new builder input/oracle/file roles differ')
    expected_derived=[]
    for row in r['original_derived_files']:
        value=pin(out/Path(row['path']).name)
        check(all(value[k]==row[k]for k in ('bytes','sha256')),'new derived code differs')
        expected_derived.append(value)
    check(p['derived_files']==v['derived_files']==expected_derived,'new derived roles differ')
    check(v['passed']is True and v['error']is None and v['volume']==str(out/'resources.sqlite')and
          v['final_volume']==pin(out/'resources.sqlite')and v['original_inputs_unchanged']is True and
          v['complete_file_readback']is True and v['fresh_ARM_instance']is True and
          v['readonly_reopen_volume_unchanged']is True,'complete new logical result required')
    check(set(v['phases'])=={'create','reopen'},'two separate phases required')
    results={};traces={}
    for phase in ('create','reopen'):
        rec=v['phases'][phase];expected=out/phase/'RESULT.json'
        check(rec['returncode']==0 and rec['passed']is True and rec['result']==pin(expected),'phase receipt differs')
        phase_result=read(expected)
        check(phase_result['pass']is True and phase_result['runtime_oracle_proof']==r['oracle_proof']and
              phase_result['runtime_oracle_inputs_unchanged']is True and phase_result['raw_unchanged']is True,
              'phase resource/source validation failed')
        check([{k:f[k]for k in ('path','bytes','sha256')}for f in phase_result['files']]==prepared['expected_files']and
              all(f['all_bytes_equal']is True for f in phase_result['files']), 'phase file bytes differ')
        check(phase_result['calls']and all(c['completed']is True and c['ABI_preserved']is True and
              c['mode']==16 and c['error']is None for c in phase_result['calls']), 'phase native call failure')
        traces[phase]=trace_closure(out/phase,phase_result,phase=='reopen')
        results[phase]=phase_result
    members=results['reopen']['native_members']
    check([m['path']for m in members]==['I:/phoenix/scpd/locales/en/iconsColor.res',
          'I:/phoenix/clnk/locales/zh_CN/strings.res','J:/phoenix/syst/locales/zh_CN/supportedLocales','H:/copysamples']and
          all(m['passed']is True and m['expected_sha256']==m['actual_sha256']for m in members),
          'four original resource members required')
    h=next(m for m in members if m['path']=='H:/copysamples')
    check(h['bytes']==1 and h['actual_sha256']==hashlib.sha256(b'\n').hexdigest()and
          h['read_call']['return']==1 and h['EOF_call']['return']==0 and h['close_call']['return']==0,
          'experimental H LF/EOF/close required')
    check(v['native_members']==members,'reopen member receipt differs')
    return dict(builder_result=pin(out/'RUN-RESULT.json'),create=pin(out/'create/RESULT.json'),
        reopen=pin(out/'reopen/RESULT.json'),new_volume=v['final_volume'],native_members=members,trace_closure=traces,
        first_copy_parser_or_GUI=False,physical_NAND=False)

def run(path):
    start=time.monotonic();safe_host();path=Path(path).resolve(strict=True)
    check(shutil.disk_usage(path.parent).free>=1400*1024**2,'prepare disk bound')
    r=validate_request(path);out=Path(r['monitor_output']);worker=Path(r['worker_output'])
    safe_new(out);safe_new(worker)
    check(shutil.disk_usage(path.parent).free>=1200*1024**2,'execution disk bound')
    out.mkdir();execution=dict(schema='si34-experimental-logical-execution/1',request=pin(path),
        command=r['argv'],environment=r['environment'],cwd=r['cwd'],bounds=BOUNDS,source=r['source'],
        process_group='new builder-owned session; child harnesses inherit',old_volume_or_NAND_input=False)
    write(out/'EXECUTION.json',execution)
    result=dict(schema='si34-experimental-logical-monitor-result/1',passed=False,request=pin(path),execution=pin(out/'EXECUTION.json'))
    try:
        result['process']=monitor(r['argv'],out,worker,r['environment']);check_process(result['process'])
        # monitor kills/reaps the owned group before potentially slow postchecks.
        result['native_validation']=native_results(r)
        check(validate_request(path)==r,'request or sources changed during component')
        result['post_run_inputs_rechecked']=True
        result['passed']=True
    except BaseException as error:result['error']=dict(type=type(error).__name__,message=str(error))
    result['complete_elapsed_seconds']=time.monotonic()-start
    if result['complete_elapsed_seconds']>BOUNDS['external_wall_seconds']:
        result['passed']=False;result['error']=dict(type='TimeoutError',message='complete admission/process/postcheck wall bound')
    result['scope']=dict(experimental_resource_component_only=True,first_copy_GUI=False,ordinary_install=False,physical_device=False)
    try:
        check(output_size([out,worker])<=128*1024**2,'final output bound before hashing')
        result['output_files']=[pin(p)for p in output_files([out,worker])]
    except BaseException as error:
        result['passed']=False;result['output_files']=[];result['output_recording_error']=repr(error)
    result['complete_elapsed_seconds']=time.monotonic()-start
    if result['complete_elapsed_seconds']>BOUNDS['external_wall_seconds']:
        result['passed']=False;result['error']=dict(type='TimeoutError',message='complete output validation wall bound')
    encoded=(json.dumps(result,indent=2)+'\n').encode()
    try:
        check(output_size([out,worker])+len(encoded)<=128*1024**2,'final output plus receipt exceeds bound')
    except BaseException as error:
        result['passed']=False;result['error']=dict(type=type(error).__name__,message=str(error))
    write(out/'RESULT.json',result)
    return result

def validate_completed(path):
    r=validate_request(path);out=Path(r['monitor_output']);worker=Path(r['worker_output'])
    v=read(out/'RESULT.json');e=read(out/'EXECUTION.json')
    check(v['schema']=='si34-experimental-logical-monitor-result/1'and v['passed']is True and
          v['request']==pin(path)and v['execution']==pin(out/'EXECUTION.json')and
          v['post_run_inputs_rechecked']is True and not v.get('error')and not v.get('output_recording_error'),
          'completed exact monitor result required')
    check(e==dict(schema='si34-experimental-logical-execution/1',request=pin(path),
        command=r['argv'],environment=r['environment'],cwd=r['cwd'],bounds=BOUNDS,source=r['source'],
        process_group='new builder-owned session; child harnesses inherit',old_volume_or_NAND_input=False),
        'exact monitor invocation required')
    check_process(v['process'])
    check(type(v['complete_elapsed_seconds'])in (int,float)and
          0<v['complete_elapsed_seconds']<=BOUNDS['external_wall_seconds'],'complete time bound')
    check(v['scope']==dict(experimental_resource_component_only=True,first_copy_GUI=False,
          ordinary_install=False,physical_device=False),'component-only result scope required')
    expected=exact_outputs(out,worker)
    check(v['output_files']==expected,'complete unique raw output pins required')
    check(output_size([out,worker])<=128*1024**2,'final output bound')
    check(v['native_validation']==native_results(r),'native evidence differs')
    return v

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--request',type=Path,required=True)
    mode=p.add_mutually_exclusive_group();mode.add_argument('--prepare',action='store_true');mode.add_argument('--execute-logical-component',action='store_true');mode.add_argument('--validate-completed',action='store_true')
    a=p.parse_args()
    if a.prepare:answer=prepare(a.request)
    elif a.execute_logical_component:
        answer=run(a.request);print(json.dumps({'passed':answer['passed'],'request':answer['request']}));raise SystemExit(0 if answer['passed']else 1)
    elif a.validate_completed:
        validate_completed(a.request);answer=dict(validated_completed=pin(Path(read(a.request)['monitor_output'])/'RESULT.json'),new_ARM_executed=False)
    else:validate_request(a.request);answer=dict(validated=pin(a.request),ARM_executed=False)
    print(json.dumps(answer))
