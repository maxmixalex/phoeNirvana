#!/usr/bin/env python3
"""Execute only an explicitly reviewed SEM/FILE comparison component plan."""
import argparse
import gzip
import io
import json
import math
import os
from pathlib import Path
import signal
import sqlite3
import sys
import time
import zipfile

import prepare_si34_stdio_comparison as prep
import si34_stdio_owned_monitor as monitor
from si34_sample_stdio_compare import validate as validate_leaf
from si34_native_sem import RANGES
from si34_stdio_sem_ledger import validate as validate_sem, NAME as SEM_ROLE
from lean.runtime_oracles import load, check_proof

need, pin, smallpin = prep.need, prep.pin, prep.smallpin
NATIVE_ROLES = ('RESULT.json','logical-trace.jsonl.gz','call-journal.jsonl')
PROCESS_ROLES = ('PROCESS.json','PROCESS-RESULT.json','stdout','stderr')

def trace_closure(directory,result,readonly):
    rows=[];generation=result['generation_before']
    need(type(generation)is int,'initial generation')
    with gzip.open(directory/'logical-trace.jsonl.gz','rt',encoding='utf-8') as stream:
        for line in stream:
            need(len(rows)<100000 and len(line)<=2048,'bounded full trace')
            row=json.loads(line);need(type(row)is dict,'trace row')
            op=row.get('op');need(op in ('read','write','discard','sync'),'known operation')
            need(type(row.get('generation'))is int,'generation type')
            need(not readonly or op in ('read','sync'),'readonly trace mutation')
            expected_keys={'op','generation'} if op=='sync' else {'op','generation','lba','count'}
            if op in ('read','write'):expected_keys.add('sha256')
            need(set(row)==expected_keys,'exact trace fields')
            if 'sha256'in row:need(type(row['sha256'])is str and len(row['sha256'])==64 and
                all(c in '0123456789abcdef'for c in row['sha256']),'trace digest')
            if op!='sync':
                need(type(row.get('lba'))is int and type(row.get('count'))is int and
                     0<=row['lba'] and 0<row['count'] and row['lba']+row['count']<=8192,'trace geometry')
            generation+=int(op in ('write','discard'))
            need(row['generation']==generation,'contiguous actual generation')
            rows.append(row)
    need(type(result['trace_events'])is int and len(rows)==result['trace_events'],'trace event count')
    calls=result['calls'];end=0
    journal=[json.loads(line) for line in (directory/'call-journal.jsonl').read_text().splitlines()]
    need(journal==calls,'all actual call-journal bytes represented')
    for c in calls:
        need(c['completed']is True and c['ABI_preserved']is True and c['mode']==16 and c['error']is None,'native ABI completion')
        lo,hi=c['trace_start'],c['trace_end']
        need(type(lo)is int and type(hi)is int and lo==end and lo<=hi<=len(rows),'complete call trace coverage')
        need(not readonly or c['generation_before']==c['generation_after'],'readonly call generation')
        end=hi
    need(end==len(rows),'unclaimed trace suffix')
    need(type(result['generation_after'])is int and generation==result['generation_after'],'final trace generation')
    return dict(trace_events=len(rows),calls=len(calls),readonly=readonly)

def exact_files(directory,relative):
    directory=Path(directory);expected={str(directory/name) for name in relative};actual=set()
    for p in directory.rglob('*'):
        need(not p.is_symlink(),'output symlink')
        if p.is_file():actual.add(str(p))
        else:need(p.is_dir(),'nonregular output')
    need(actual==expected,'exact required output roles: '+str(sorted(expected^actual)))
    return [pin(p) for p in sorted(actual)]

def process_check(proc,p):
    need(proc['passed']is True and type(proc['returncode'])is int and
         proc['returncode']==proc['observed_exit']==0 and proc['error']is None,'actual process exit')
    for key,limit in [('elapsed_seconds',p['bounds']['worker_seconds']),
        ('sampled_peak_RSS_bytes',p['bounds']['RSS_bytes']),('maximum_observed_output_bytes',p['bounds']['output_bytes'])]:
        value=proc[key];need(type(value)in(int,float) and math.isfinite(value) and 0<=value<=limit,'process limit '+key)
    need(type(proc['minimum_free_bytes'])is int and proc['minimum_free_bytes']>=p['bounds']['running_free'],'running free floor')
    cleanup=proc['cleanup'];need(cleanup['leader_reaped']is True and cleanup['errors']==[] and cleanup['remaining']==[] and
        cleanup['signal_ownership']=='direct child retained by waitid WNOWAIT until final wait','owned group clean/reaped')
    need(proc['creation_signals']==dict(delivered=[],pending=[],child_registered=True,
        mask_changed=False,preexec_fn=False),'uninterrupted registered creation and unchanged worker mask')

def environment(p,phase,new_uuid):
    readonly=phase['leaf']
    value={**p['environment_base'],'SI2_RESOURCE_CREATE':'0'if readonly else'1','SI2_RESOURCE_READONLY':'1'if readonly else'0'}
    if readonly:value['SI2_RESOURCE_UUID']=p['standard_uuid']if phase['name']=='standard-read'else new_uuid
    return value

def phase_result(p,phase,d,volume_before):
    name=phase['name'];nd=d/name;v=json.loads((nd/'RESULT.json').read_text())
    exact_files(nd,NATIVE_ROLES+(SEM_ROLE,) if phase['leaf'] else NATIVE_ROLES);exact_files(d/(name+'-work'),())
    need(v['pass']is True and v['native_call_safe']is True and v['raw_unchanged']is True and
         not v.get('fatal_error') and not v.get('error') and not v.get('invalid'),'native phase did not pass')
    config=json.loads(Path(p['config']['path']).read_text())
    need(v['raw']==smallpin(config['raw']) and v['adapter']==smallpin(config['adapter']) and
         v['script']==smallpin(phase['source']['path']),'native exact source identities')
    profile,oracles,proof=load(config['pnrs'],phase['profile']['path'],
        experimental_empty_copy_list=name!='standard-read')
    need(v['runtime_oracle_proof']==proof and v['runtime_oracle_inputs_unchanged']is True,'exact runtime oracle')
    check_proof(proof)
    expected=[dict(path=x['target'].replace(':/',':\\'),bytes=x['bytes'],sha256=x['sha256']) for x in profile['files']]
    need([{k:f[k] for k in ('path','bytes','sha256')} for f in v['files']]==expected and
         all(f['all_bytes_equal']is True for f in v['files']),'full E/I payload bytes')
    need(v['VFS_original_init_completed']is True and v['REL_existing_volume_reopened']is True and
         v['A_mount_call']['completed']is True and v['A_mount_call']['return']==0,'original VFS/REL setup')
    out=dict(result=pin(nd/'RESULT.json'),trace=trace_closure(nd,v,phase['leaf']))
    if phase['leaf']:
        need(pin(phase['volume'])==volume_before and v['generation_before']==v['generation_after'] and
             v['media_before']==v['media_after'],'original/shared volume unchanged')
        need(len(v['native_members'])==4 and all(x['passed']is True for x in v['native_members']), 'native I/J/H resource controls')
        with zipfile.ZipFile(io.BytesIO(oracles['samples.zip'])) as z: payload=z.read('copysamples')
        raw=Path(config['raw']).read_bytes()
        out['leaf']=validate_leaf(v,raw,payload);out['SEM']=validate_sem(v['native_SEM'],nd)
        import hashlib
        expected_code=[dict(start=a,end=b,sha256=hashlib.sha256(raw[a-0x10000000:b-0x10000000]).hexdigest())for a,b in RANGES]
        need(v['native_SEM']['code_ranges']==expected_code,'original SEM code bytes')
        need(v['active_model_lock']is None and not v['leaf_forbidden_hits'],'no live protection or whole-copy entry')
        out['volume_after']=pin(phase['volume'])
    else:
        need(v['create_complete']is True,'original REL creation complete')
        media=v['media_after'];need(media['sector_bytes']==2048 and media['sectors']==8192 and
            media['capacity_bytes']==16777216 and media['base_sha256']is None,'new isolated logical geometry')
        out['new_volume']=pin(phase['volume']);out['new_uuid']=media['uuid']
        db=sqlite3.connect(Path(phase['volume']).as_uri()+'?mode=ro&immutable=1',uri=True)
        try:
            need(db.execute('PRAGMA quick_check').fetchone()==('ok',),'new SQLite integrity')
            meta=dict(db.execute('SELECT key,value FROM meta'))
            need(meta['uuid']==media['uuid'] and int(meta['generation'])==media['generation'],'new actual media identity')
        finally:db.close()
    return out

def execute(path,sha):
    start=time.monotonic();deadline=start+prep.BOUNDS['total_seconds']
    path=Path(path).absolute();d=path.parent
    need(smallpin(path)['sha256']==sha,'explicit PLAN hash')
    need(monitor.free_bytes(d)>=prep.BOUNDS['prepare_free'],'1400 MiB readmission floor')
    p=prep.validate_plan(path)
    need(p['interpreter']==pin(Path(sys.executable).resolve()) and not sys.flags.optimize,'exact unoptimized interpreter')
    for n in ('FINAL.json','EXECUTION.json','lf.sqlite','lf.sqlite-journal','lf.sqlite-wal','lf.sqlite-shm',
              *[q['name']+suffix for q in p['phases'] for suffix in ('','-work','-monitor')]):
        need(not (d/n).exists() and not (d/n).is_symlink(),'unused phase/output required: '+n)
    need(monitor.free_bytes(d)>=prep.BOUNDS['start_free'],'1200 MiB execution floor')
    monitor.publish(d/'EXECUTION.json',dict(schema='si34-native-stdio-comparison-execution/2',
        plan=pin(path),source=pin(Path(__file__).resolve()),phases=p['phases'],bounds=p['bounds'],scope=p['scope']))
    result=dict(schema='si34-native-stdio-comparison-result/2',plan=pin(path),passed=False,
                scope=p['scope'],phases=[],all_outputs_retained=True)
    try:
        new=None
        for phase in p['phases']:
            need(time.monotonic()<deadline,'complete comparison deadline')
            readonly=phase['leaf'];before=pin(phase['volume']) if readonly else None
            uuid=p['standard_uuid'] if phase['name']=='standard-read' else (new['new_uuid'] if readonly else None)
            if phase['name']=='lf-read':need(before==new['new_volume'],'only the just-created LF volume may be read')
            env=environment(p,phase,uuid)
            proc=monitor.run_owned(phase['command'],d,d/(phase['name']+'-monitor'),env,
                wall=p['bounds']['worker_seconds'],overall_deadline=deadline,
                rss_limit=p['bounds']['RSS_bytes'],output_limit=p['bounds']['output_bytes'],free_floor=p['bounds']['running_free'])
            row=dict(name=phase['name'],command=phase['command'],environment=env,process=proc,volume_before=before)
            result['phases'].append(row)
            process_check(proc,p)
            exact_files(d/(phase['name']+'-monitor'),PROCESS_ROLES)
            row['validation']=phase_result(p,phase,d,before)
            if not readonly:new=row['validation']
            need(prep.validate_plan(path)==p,'input/source closure after phase')
        result['passed']=True
    except BaseException as error:
        result['error']=dict(type=type(error).__name__,message=str(error))
    try:
        need(prep.validate_plan(path)==p,'final source/input closure')
        result['inputs_rechecked']=True
    except BaseException as error:result['passed']=False;result['input_error']=repr(error)
    result['output_files']=[pin(x)for x in sorted(d.rglob('*'))if x.is_file()and x.name!='FINAL.json']
    if monitor.output_bytes(d)+len(json.dumps(result).encode())>prep.BOUNDS['output_bytes']:result['passed']=False;result['output_limit_exceeded']=True
    result['elapsed_seconds']=time.monotonic()-start
    if result['elapsed_seconds']>=prep.BOUNDS['total_seconds']:result['passed']=False;result['deadline_exceeded']=True
    monitor.publish(d/'FINAL.json',result)
    print(json.dumps(dict(passed=result['passed'],result=smallpin(d/'FINAL.json'),error=result.get('error'))))
    return 0 if result['passed'] else 1

def validate_completed(path,sha):
    path=Path(path).absolute();d=path.parent;need(smallpin(path)['sha256']==sha,'explicit plan hash')
    p=prep.validate_plan(path);v=json.loads((d/'FINAL.json').read_text())
    need(v['schema']=='si34-native-stdio-comparison-result/2' and v['passed']is True and
         v['inputs_rechecked']is True and v['scope']==prep.SCOPE and v['plan']==pin(path) and
         0<v['elapsed_seconds']<930 and not any(v.get(k)for k in ('error','input_error','deadline_exceeded','output_limit_exceeded')),'successful complete result')
    need([r['name'] for r in v['phases']]==[r['name'] for r in p['phases']],'three exact phases')
    execution=json.loads((d/'EXECUTION.json').read_text())
    need(execution==dict(schema='si34-native-stdio-comparison-execution/2',plan=pin(path),
        source=pin(Path(__file__).resolve()),phases=p['phases'],bounds=p['bounds'],scope=p['scope']),'exact execution receipt')
    new=None
    for phase,row in zip(p['phases'],v['phases']):
        process_check(row['process'],p)
        env=environment(p,phase,new['new_uuid']if new else None)
        need(row['command']==phase['command'] and row['environment']==env,'exact command/environment')
        exact_files(d/(phase['name']+'-monitor'),PROCESS_ROLES)
        process=json.loads((d/(phase['name']+'-monitor')/'PROCESS.json').read_text())
        need(set(process)=={'pid','pgid','argv','cwd','environment','source_session_owned'} and
            type(process['pid'])is int and process['pid']>0 and process['pgid']==process['pid'] and
            process['argv']==phase['command'] and process['environment']==env and process['cwd']==str(d) and
            process['source_session_owned']is True,'actual owned process argv/environment')
        need(json.loads((d/(phase['name']+'-monitor')/'PROCESS-RESULT.json').read_text())==row['process'],'actual process receipt')
        need(row['validation']==phase_result(p,phase,d,row['volume_before']),'native completion recomputation')
        if phase['name']=='lf-create':new=row['validation']
        elif phase['name']=='lf-read':need(row['volume_before']==new['new_volume'],'exact created-to-read volume chain')
    need(v['output_files']==[pin(x)for x in sorted(d.rglob('*'))if x.is_file()and x.name!='FINAL.json'], 'complete pinned original outputs')
    need(monitor.output_bytes(d)<=prep.BOUNDS['output_bytes'],'final output budget')
    return dict(completed=smallpin(d/'FINAL.json'),scope=prep.SCOPE)

if __name__=='__main__':
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--plan',type=Path,required=True);ap.add_argument('--sha256',required=True)
    group=ap.add_mutually_exclusive_group();group.add_argument('--execute',action='store_true');group.add_argument('--validate-completed',action='store_true')
    a=ap.parse_args()
    def interrupted(signum,frame):raise InterruptedError('owned component signal '+str(signum))
    for sig in (signal.SIGTERM,signal.SIGINT):signal.signal(sig,interrupted)
    if a.execute:raise SystemExit(execute(a.plan,a.sha256))
    elif a.validate_completed:print(json.dumps(validate_completed(a.plan,a.sha256)))
    else:
        need(smallpin(a.plan)['sha256']==a.sha256,'explicit plan hash');prep.validate_plan(a.plan)
        print(json.dumps(dict(validated=smallpin(a.plan),ARM_executed=False)))
