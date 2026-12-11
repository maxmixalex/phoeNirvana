"""Host admission/monitor for one original native-SEM, readonly stdio leaf."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import time
import prepare_si34_native_sem_leaf as prep
import si34_sample_copy_leaf as leaf
import si34_native_sem as sem

ROOT=prep.ROOT;WORK=prep.WORK
pin,read,write,need,checked=prep.pin,prep.read,prep.write,prep.need,prep.checked
ROLES=('native/RESULT.json','native/logical-trace.jsonl.gz','native/call-journal.jsonl',
       'execution/EXECUTION.json','execution/builder.stdout','execution/builder.stderr')
SCOPE=dict(original_native_SEM_and_stdio_leaf_only=True,full_copy=False,GUI=False,FFX=False,physical_device=False)

def source_tree():
    need(not subprocess.check_output(['git','-C',str(ROOT),'status','--porcelain'],text=True),'new source tree must be frozen/clean')
    return dict(root=str(ROOT),commit=subprocess.check_output(['git','-C',str(ROOT),'rev-parse','HEAD'],text=True).strip(),
                files=[pin(ROOT/'tools'/n)for n in prep.SOURCE_NAMES])

def request_value(path):
    path=Path(path).absolute();d=path.parent;r,v,m=prep.parent()
    need(WORK/'recovery'in path.parents and path.name=='REQUEST.json','new fixed recovery request')
    original=next(x for x in r['original_derived_files']if Path(x['path']).name=='strict-resource-harness.py')
    backend=next(x for x in r['original_derived_files']if Path(x['path']).name=='si2_strict_backend.py')
    code,diff=prep.derive(checked(original).read_text())
    need((d/'native-sem-leaf-harness.py').read_text()==code and (d/'reference-to-native-sem.diff').read_text()==diff and
         (d/'si2_strict_backend.py').read_bytes()==checked(backend).read_bytes(),'exact three derived files')
    volume=v['native_validation']['new_volume'];checked(volume)
    argv=r['argv'];ref=Path(argv[argv.index('--reference')+1]);elf=ref/'logical_adapter.elf'
    command=[sys.executable,str(d/'native-sem-leaf-harness.py'),'--historical-root',str(WORK),'--elf',str(elf),
             '--logical-volume',volume['path'],'--resources',argv[argv.index('--resources')+1],
             '--output',str(d/'native'),'--run-dir',str(d/'work')]
    reopen=read(v['native_validation']['reopen']['path'])
    env={**r['environment'],'SI2_RESOURCE_CREATE':'0','SI2_RESOURCE_READONLY':'1','SI2_RESOURCE_UUID':reopen['media_after']['uuid']}
    return dict(schema='si34-native-SEM-readonly-leaf-request/1',request_path=str(path),source=source_tree(),
        parent_request=pin(prep.REQUEST),parent_monitor=pin(prep.MONITOR),parent_completed=pin(prep.RESULT),
        parent_execution=v['execution'],parent_output_pins=v['output_files'],parent_python=r['python'],
        parent_protected_inputs=r['protected_inputs'],parent_original_derived=r['original_derived_files'],
        original_harness=original,original_backend=backend,
        derived=[pin(d/n)for n in ('native-sem-leaf-harness.py','si2_strict_backend.py','reference-to-native-sem.diff')],
        logical_backing=volume,adapter=pin(elf),raw=next(x for x in r['protected_inputs']if x['path'].endswith('/CM24.raw')),
        oracle=r['oracle_proof'],argv=command,environment=env,cwd=str(prep.MONITOR.parent.parent.parent/'phoe-sample-oracle'),
        bounds=m.BOUNDS,required_output_roles=list(ROLES),scope=SCOPE,
        original_per_call_limits=dict(instructions=300000000,microseconds=20000000),
        fresh_ARM_instance=True,no_volume_copy=True,read_only_shared_parent=True,
        live_size_accounting='Conservative a044 sample covers entire preparation directory including work and counts monitor output twice; final fixed role size is exact.',
        no_success_SEM_stub=True,fixture='original SEM instructions; existing single-task allocator/protect/preempt ABI fixture; no scheduler',
        explicit_execution_flag='--execute-native-sem-leaf')

def validate_request(path):
    old=pin(path);r=read(path)
    need(r==request_value(path)and pin(path)==old,'complete native-SEM request changed')
    return r

def prepare(directory):
    d=prep.materialize(directory);p=d/'REQUEST.json';r=request_value(p)
    for name in ('native','work','execution'):prep.monitor_module().safe_new(d/name)
    write(p,r);return dict(request=pin(p),ARM_executed=False,volume_copied=False)

def outputs(d,m):
    expected=sorted(d/n for n in ROLES)
    actual=[p for p in m.output_files([d/'native',d/'work',d/'execution'])if p!=d/'execution/RESULT.json']
    need(actual==expected,'complete fixed native-SEM output roles')
    return [pin(p)for p in expected]

def validate_native(d,r,m):
    outputs(d,m);v=read(d/'native/RESULT.json');raw=checked(r['raw']).read_bytes()
    need(v['pass']is True and v['native_call_safe']is True and not v.get('error')and not v.get('fatal_error')and not v.get('invalid')and
         v['raw_unchanged']is True and v['raw']==r['raw']and v['adapter']==r['adapter']and
         v['script']==pin(d/'native-sem-leaf-harness.py'),'native result original identities')
    need(v['logical_backing_before']==v['logical_backing_after']==r['logical_backing']and
         pin(r['logical_backing']['path'])==r['logical_backing']and v['generation_before']==v['generation_after']and
         v['media_before']==v['media_after'],'readonly backing and generation')
    need(v['runtime_oracle_proof']==r['oracle']and v['runtime_oracle_inputs_unchanged']is True,'native oracle closure')
    expected=read(checked(r['parent_completed']))['native_validation']
    parent=read(checked(expected['reopen']))
    need([{k:f[k]for k in ('path','bytes','sha256')}for f in v['files']]==[{k:f[k]for k in ('path','bytes','sha256')}for f in parent['files']]and
         all(f['all_bytes_equal']is True for f in v['files']),'original E/I full readback')
    need([{k:x[k]for k in ('path','bytes','actual_sha256','expected_sha256')}for x in v['native_members']]==
         [{k:x[k]for k in ('path','bytes','actual_sha256','expected_sha256')}for x in parent['native_members']]and
         all(x['passed']is True for x in v['native_members']),'original I/J/H member evidence')
    calls=v['calls'];need(calls and all(c['completed']is True and c['ABI_preserved']is True and c['mode']==16 and c['error']is None for c in calls),'all original calls returned')
    need([c['entry']for c in calls[:4]]==['0x104b7614','0x30000000','0x10a4d6a8','0x10499c18']or
         ([c['entry']for c in calls[:1]]==['0x104b7614']and calls[1]['name']=='plb_init'and [c['entry']for c in calls[2:4]]==['0x10a4d6a8','0x10499c18']), 'original init prefix with explicit native SEM init')
    need(v['VFS_original_init_completed']is True and v['REL_existing_volume_reopened']is True and
         v['A_mount_call']['return']==0,'original initialization and mount completed')
    leaf_result=leaf.validate_leaf(v,raw);sem_result=sem.validate(v['native_SEM'])
    expected_code=[dict(start=a,end=b,sha256=hashlib.sha256(raw[a-sem.BASE:b-sem.BASE]).hexdigest())for a,b in sem.RANGES]
    need(v['native_SEM']['code_ranges']==expected_code,'complete original SEM code windows')
    for e in v['native_SEM']['events']:
        need(0<=e['call_index']<len(calls),'SEM outer-call association')
        if e['operation']=='information':
            fp=e['args'][0]-28
            need(len([a for a in v['allocations']if a['address']==fp and a['bytes']>=76])==1,'FILE allocation identity')
    need(v['active_model_lock']is None and not v['leaf_backend_mutations']and not v['leaf_forbidden_hits']and
         all(v['format_denial_words'].get(hex(pc))==raw[pc-sem.BASE:pc-sem.BASE+4].hex()for pc in (0x1049574c,0x104cad58,0x104bb550,0x104c6a14)),
         'no mutation, format or remaining protection')
    return dict(native_result=pin(d/'native/RESULT.json'),leaf=leaf_result,native_SEM=sem_result,
                trace=m.trace_closure(d/'native',v,True),logical_backing=r['logical_backing'],scope=SCOPE)

def execution(r,path):
    return dict(schema='si34-native-SEM-leaf-execution/1',request=pin(path),command=r['argv'],environment=r['environment'],
                cwd=r['cwd'],bounds=r['bounds'],source=r['source'],parent_completed=r['parent_completed'],scope=SCOPE)

def run(path):
    start=time.monotonic();path=Path(path).absolute();d=path.parent;m=prep.monitor_module();m.safe_host()
    need(shutil.disk_usage(d).free>=1400*1024**2,'prepare disk bound');r=validate_request(path)
    for n in ('native','work','execution'):m.safe_new(d/n)
    need(shutil.disk_usage(d).free>=1200*1024**2,'execution disk bound');out=d/'execution';out.mkdir();write(out/'EXECUTION.json',execution(r,path))
    result=dict(schema='si34-native-SEM-leaf-monitor-result/1',passed=False,request=pin(path),execution=pin(out/'EXECUTION.json'),scope=SCOPE)
    try:
        # Frozen a044 monitor owns worker and all same-process-group descendants, including cleanup on failure.
        result['process']=m.monitor(r['argv'],out,d,r['environment']);m.check_process(result['process'])
        result['native_validation']=validate_native(d,r,m)
        need(validate_request(path)==r,'post-run complete source and parent revalidation');result['inputs_rechecked']=True;result['passed']=True
    except BaseException as error:result['error']=dict(type=type(error).__name__,message=str(error))
    try:
        result['output_files']=outputs(d,m)
        need(m.output_size([out,d/'native',d/'work'])<=128*1024**2,'final output budget')
    except BaseException as error:
        result['passed']=False;result['output_recording_error']=repr(error)
        result['output_files']=[pin(p)for p in m.output_files([out,d/'native',d/'work'])]
    result['complete_elapsed_seconds']=time.monotonic()-start
    if result['complete_elapsed_seconds']>930:result['passed']=False;result['deadline_error']='complete admission/process/postcheck/output 930s exceeded'
    try:need(m.output_size([out,d/'native',d/'work'])+len((json.dumps(result,indent=2)+'\n').encode())<=128*1024**2,'final output plus result budget')
    except BaseException as error:result['passed']=False;result['final_size_error']=repr(error)
    write(out/'RESULT.json',result);return result

def validate_completed(path):
    r=validate_request(path);d=Path(path).parent;m=prep.monitor_module();v=read(d/'execution/RESULT.json')
    need(v['schema']=='si34-native-SEM-leaf-monitor-result/1'and v['passed']is True and v['inputs_rechecked']is True and
         v['request']==pin(path)and v['execution']==pin(d/'execution/EXECUTION.json')and v['scope']==SCOPE and
         not any(v.get(k)for k in ('error','deadline_error','output_recording_error','final_size_error')),'completed exact SEM leaf')
    need(read(d/'execution/EXECUTION.json')==execution(r,path),'exact worker execution')
    m.check_process(v['process']);need(type(v['complete_elapsed_seconds'])in(int,float)and 0<v['complete_elapsed_seconds']<=930,'complete time budget')
    need(v['output_files']==outputs(d,m)and m.output_size([d/'execution',d/'native',d/'work'])<=128*1024**2,'complete output pin/budget closure')
    need(v['native_validation']==validate_native(d,r,m),'native recomputation differs');return v

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--directory',type=Path);p.add_argument('--request',type=Path)
    g=p.add_mutually_exclusive_group();g.add_argument('--prepare',action='store_true');g.add_argument('--execute-native-sem-leaf',action='store_true');g.add_argument('--validate-completed',action='store_true')
    a=p.parse_args()
    if a.prepare:need(a.directory is not None and a.request is None,'prepare only with new directory');answer=prepare(a.directory)
    else:
        need(a.request is not None and a.directory is None,'exact request required')
        if a.execute_native_sem_leaf:
            answer=run(a.request);print(json.dumps({'passed':answer['passed'],'request':answer['request']}));raise SystemExit(0 if answer['passed']else 1)
        elif a.validate_completed:validate_completed(a.request);answer={'validated_completed':pin(a.request),'new_ARM':False}
        else:validate_request(a.request);answer={'validated':pin(a.request),'new_ARM':False}
    print(json.dumps(answer))
