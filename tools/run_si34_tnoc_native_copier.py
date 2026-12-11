#!/usr/bin/env python3
"""Review-bound one-phase copier execution; validation and imports are host only."""
import argparse
import importlib
import importlib.util
import io
import json
import math
import os
from pathlib import Path
import re
import sqlite3
import sys
import time
import zipfile
# -I removes the script directory. Add only this exact script's directory;
# plan_checked subsequently proves that it is the reviewed frozen tools tree.
sys.path.insert(0,str(Path(__file__).resolve().parent))
import si34_stdio_owned_monitor as monitor
from host_owned_model_process import Deadline
from prepare_si34_stdio_comparison import pin,smallpin,need
from prepare_si34_tnoc_native_copier import WORKERS,BOUNDS,SCOPE,backend,derive,argv,environment
from run_si34_stdio_comparison import trace_closure,exact_files,NATIVE_ROLES,PROCESS_ROLES
from si34_tnoc_native_copier import validate as validate_copier,destination
from si34_tnoc_native_copier_sem import validate_file_io as validate_sem
from lean.runtime_oracles import load,check_proof


def load_json(path,maximum=16*1024**2):
    p=Path(path);before=pin(p);need(before['bytes']<=maximum,'bounded JSON input')
    def pairs(rows):
        result={}
        for key,value in rows:need(key not in result,'duplicate JSON key');result[key]=value
        return result
    value=json.loads(p.read_bytes(),object_pairs_hook=pairs,
                     parse_constant=lambda value:(_ for _ in ()).throw(ValueError('nonfinite JSON')))
    need(pin(p)==before,'JSON changed during reading');return value


def recheck(rows):
    for row in rows:need(pin(row['path'])==row,'pinned source/input changed: '+row['path'])


def loaded_source_closure(p,d):
    """Bind executing local Python modules, not merely files in an inventory."""
    source=d/'source';expected={row['path']:row for row in p['frozen_sources']}
    need(Path(__file__).resolve()==source/'tools/run_si34_tnoc_native_copier.py','CLI must execute from frozen source')
    sys.path.insert(0,str(source/'host'))
    modules={__name__:sys.modules[__name__]}
    names=('prepare_si34_tnoc_native_copier','si34_stdio_owned_monitor','host_owned_model_process',
      'host_evidence_resolver','prepare_si34_stdio_comparison','run_si34_stdio_comparison',
      'si34_tnoc_native_copier','si34_tnoc_native_copier_sem','si34_sample_copy_leaf','si34_sample_stdio_compare','si34_stdio_sem_ledger',
      'si34_native_sem','prepare_si34_sample_copy_contract','lean.runtime_oracles','lean.resource_profiles',
      'lean.sample_optional','phoedisk','phoedisk.store')
    for name in names:modules[name]=importlib.import_module(name)
    # resource_profiles uses this exact dynamic import target. Load its original
    # module without invoking its CLI and include its actual __file__ identity.
    payload=source/'legacy/CM24/source/boot/tools/resource_payload.py'
    spec=importlib.util.spec_from_file_location('tnoc_frozen_payload_identity',payload)
    dynamic=importlib.util.module_from_spec(spec);spec.loader.exec_module(dynamic)
    modules['tnoc_frozen_payload_identity']=dynamic
    lean=sys.modules['lean'];need(list(lean.__path__)==[str(source/'tools/lean')],'exact local namespace package')
    rows=[]
    for name,module in modules.items():
        actual=pin(Path(module.__file__).resolve());need(expected.get(actual['path'])==actual,'loaded source outside frozen closure: '+name)
        rows.append(dict(module=name,file=actual))
    need({x['file']['path']for x in rows}==set(expected),'every frozen local source has an actual loaded identity')
    profiles=modules['lean.resource_profiles'];oracles=modules['lean.runtime_oracles']
    need(profiles.ROOT==oracles.ROOT==source,'dynamic oracle loader root is frozen')
    objects=(plan_checked,execute,backend,derive,argv,environment,pin,smallpin,need,trace_closure,
             monitor.run_owned,Deadline.check,validate_copier,validate_sem,load,check_proof,
             modules['si34_tnoc_native_copier_sem'].NativeFileIOSem.final,
             modules['si34_native_sem'].NativeSem.__init__)
    for function in objects:
        origin=str(Path(function.__code__.co_filename).resolve())
        need(origin in expected and pin(origin)==expected[origin],'executing function source differs from frozen module')
    # Catch an already-imported local module through another search path.
    for name,module in tuple(sys.modules.items()):
        origin=getattr(module,'__file__',None)
        if not origin:continue
        origin=Path(origin).resolve()
        if name.split('.')[0]in {n.split('.')[0]for n in names}:
            need(str(origin)in expected and pin(origin)==expected[str(origin)],'local imported dependency escaped frozen closure')
    return rows


def plan_checked(path,sha):
    path=Path(path).absolute();need(pin(path)['sha256']==sha,'exact reviewed plan SHA')
    p=load_json(path);d=path.parent;c=p['configuration']
    need(p['schema']=='si34-tnoc-native-copier-plan/2' and p['execution_authorized']is False and
         p['scope']==SCOPE and p['bounds']==BOUNDS,'plan schema, scope or bounds differ')
    recheck(p['protected']+p['dependencies']+p['frozen_sources']+[p['interpreter'],p['backend']])
    need(p['interpreter']==pin(Path(sys.executable).resolve()) and not sys.flags.optimize and
         sys.flags.isolated and sys.flags.dont_write_bytecode,'same isolated unoptimized -I -B interpreter')
    loaded_source_closure(p,d)
    need((d/'si2_strict_backend.py').read_text()==backend(d),'exact owned backend derivation')
    need([r['name']for r in p['phases']]==['standard-copy','standard-reopen','lf-copy','lf-reopen'],'four exact phase roles')
    for q in p['phases']:
        name,original_sha=WORKERS[q['kind']];original=Path(c['r4'])/'prepared'/(name+'.py')
        need(pin(original)['sha256']==original_sha,'original r4 source changed');destination(q['destination'])
        need(type(q['uuid'])is str and re.fullmatch('[0-9a-f]{32}',q['uuid']) and int(q['uuid'],16)>0,'new UUID shape')
        need(q['name']==q['kind']+'-'+q['operation'] and q['operation']in('copy','reopen'),'phase identity')
        code,diff=derive(original.read_text(),c,d,q['destination'],q['operation'],q['kind'])
        need(q['worker']['path']==str(d/(q['name']+'.py')) and q['diff']['path']==str(d/(q['name']+'.diff')),
             'worker/diff paths belong to owned output')
        need(Path(q['worker']['path']).read_text()==code and Path(q['diff']['path']).read_text()==diff,'exact derived bytes')
        recheck([q['worker'],q['diff'],q['source']])
        need(q['source']==pin(c[q['kind']]) and q['volume']==str(d/(q['kind']+'.sqlite')),'only named new backend')
        need(q['argv']==argv(c,d,q['name']) and q['environment']==environment(d,q['kind'],q['uuid'],q['operation']),
             'complete argv/environment differs')
    for a,b in ((p['phases'][0],p['phases'][1]),(p['phases'][2],p['phases'][3])):
        need(all(a[k]==b[k]for k in('uuid','destination','volume','source')),'copy/reopen identity chain')
    return p


def clone_owned(source_pin,target,new_uuid):
    """Exact source bytes first, then only new clone UUID; never overwrite."""
    need(type(new_uuid)is str and re.fullmatch('[0-9a-f]{32}',new_uuid) and int(new_uuid,16)>0,'new UUID shape')
    source=Path(source_pin['path']);target=Path(target).absolute();recheck([source_pin])
    need(source_pin['stat']['st_nlink']==1,'hardlinked source forbidden')
    need(all(not p.is_symlink()for p in(target,*target.parents)),'symlink clone path forbidden')
    need(not target.exists(),'existing destination namespace cannot be overwritten')
    for suffix in('-journal','-wal','-shm'):
        need(not Path(str(source)+suffix).exists() and not Path(str(target)+suffix).exists(),'SQLite sidecar forbidden')
    infd=os.open(source,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        s=os.fstat(infd);need(all(getattr(s,k)==source_pin['stat'][k]for k in source_pin['stat']), 'opened source inode changed')
        outfd=os.open(target,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        try:
            with os.fdopen(os.dup(infd),'rb')as src,os.fdopen(os.dup(outfd),'wb')as out:
                while block:=src.read(1024*1024):out.write(block)
                out.flush();os.fsync(out.fileno())
        finally:os.close(outfd)
    finally:os.close(infd)
    recheck([source_pin]);copied=pin(target)
    need(copied['sha256']==source_pin['sha256'] and copied['stat']['st_nlink']==1 and
         (copied['stat']['st_dev'],copied['stat']['st_ino'])!=(source_pin['stat']['st_dev'],source_pin['stat']['st_ino']),
         'clone is not a separate exact file')
    db=sqlite3.connect(target.as_uri()+'?mode=rw',uri=True)
    try:
        need(db.execute('PRAGMA quick_check').fetchone()==('ok',),'clone integrity')
        before=dict(db.execute('SELECT key,value FROM meta'));need(before['uuid']!=new_uuid,'new backend UUID required')
        db.execute("UPDATE meta SET value=? WHERE key='uuid'",(new_uuid,));db.commit()
        after=dict(db.execute('SELECT key,value FROM meta'));need(after=={**before,'uuid':new_uuid},'only clone UUID changed')
    finally:db.close()
    fd=os.open(target,os.O_RDONLY|os.O_NOFOLLOW)
    try:os.fsync(fd)
    finally:os.close(fd)
    return dict(source=source_pin,exact_copy=copied,owned_clone=pin(target),meta_before=before,meta_after=after)


def phase_checked(p,q,d,before):
    nd=d/q['name'];v=load_json(nd/'RESULT.json');c=p['configuration']
    exact_files(nd,NATIVE_ROLES+('native-sem.jsonl.gz',));exact_files(d/(q['name']+'-work'),())
    need(v['pass']is True and v['native_call_safe']is True and v['active_model_lock']is None and
         not v.get('fatal_error')and not v.get('error')and not v.get('invalid'),'native phase incomplete')
    profile,oracles,proof=load(c['pnrs'],c[q['kind']+'_profile'],experimental_empty_copy_list=q['kind']=='lf')
    need(v['runtime_oracle_proof']==proof and v['runtime_oracle_inputs_unchanged']is True,'complete unchanged oracle')
    check_proof(proof)
    need(v['script']==smallpin(q['worker']['path']) and v['raw']==smallpin(c['raw']) and
         v['adapter']==smallpin(c['adapter']) and v['raw_unchanged']is True,'exact actual worker/raw/adapter')
    expected=[dict(path=x['target'].replace(':/',':\\'),bytes=x['bytes'],sha256=x['sha256'])for x in profile['files']]
    need([{k:x[k]for k in('path','bytes','sha256')}for x in v['files']]==expected and
         all(x['all_bytes_equal']is True for x in v['files']),'native E/I full resource bytes')
    need(len(v['native_members'])==4 and all(x['passed']is True for x in v['native_members']),'original E/H/J/I controls')
    with zipfile.ZipFile(io.BytesIO(oracles['samples.zip']))as z:payload=z.read('copysamples')
    copied=validate_copier(v,Path(c['raw']).read_bytes(),payload)
    need(copied['destination']==q['destination'] and v['tnoc_native_copier']['phase']==q['operation'],'actual phase identity')
    readonly=q['operation']=='reopen';trace=trace_closure(nd,v,readonly);sem=validate_sem(v['native_SEM'],nd)
    need(v['SEM_validation']==sem and v['native_SEM']['validation']==sem,
         'actual worker and observer must report explicit file-I/O SEM coverage')
    need(v['media_before']['uuid']==v['media_after']['uuid']==q['uuid'],'task-owned media UUID')
    if readonly:need(pin(q['volume'])==before and v['media_before']==v['media_after'],'reopen mutated backing')
    else:need(v['generation_after']>v['generation_before'],'copy produced no actual REL writes')
    return dict(result=pin(nd/'RESULT.json'),copier=copied,trace=trace,SEM=sem,volume_after=pin(q['volume']))


def process_checked(process,p):
    need(process['passed']is True and process['returncode']==process['observed_exit']==0 and process['error']is None,
         'owned child failed or incomplete')
    for key,limit in [('elapsed_seconds',p['bounds']['command_end_seconds']),('sampled_peak_RSS_bytes',p['bounds']['RSS_bytes']),
                      ('maximum_observed_output_bytes',p['bounds']['output_bytes'])]:
        v=process[key];need(type(v)in(int,float) and math.isfinite(v)and 0<=v<=limit,'process budget '+key)
    need(process['minimum_free_bytes']>=p['bounds']['free_floor'],'free floor')
    clean=process['cleanup'];need(clean['leader_reaped']is True and clean['errors']==[]and clean['remaining']==[], 'owned cleanup')
    need(process['creation_signals']==dict(delivered=[],pending=[],child_registered=True,mask_changed=False,preexec_fn=False),
         'registered uninterrupted process creation')


def execute(path,sha,name,review):
    with Deadline()as deadline:
        path=Path(path).absolute();d=path.parent;p=plan_checked(path,sha)
        q=next(x for x in p['phases']if x['name']==name)
        review_pin=pin(review);approval=load_json(review,65536);recheck([review_pin])
        need(approval.get('plan_sha256')==sha and approval.get('native_component_reviewed')is True and
             name in approval.get('allowed_phases',[]),'root review must bind exact plan/phase')
        for suffix in('','-work','-monitor','-COMPLETION.json','-CLONE.json'):
            need(not(d/(name+suffix)).exists()and not(d/(name+suffix)).is_symlink(),'unused phase outputs')
        need(monitor.free_bytes(d)>=1200*1024**2,'start free floor')
        if q['operation']=='copy':
            clone=clone_owned(q['source'],q['volume'],q['uuid']);monitor.publish(d/(name+'-CLONE.json'),clone)
            before=clone['owned_clone']
        else:
            prev=load_json(d/(q['kind']+'-copy-COMPLETION.json'))
            need(prev['passed']is True and prev['plan']==pin(path),'successful exact preceding copy required')
            before=prev['validation']['volume_after'];recheck([before])
            prior=next(x for x in p['phases']if x['name']==q['kind']+'-copy')
            need(prev['validation']==phase_checked(p,prior,d,prev['volume_before']),'recompute preceding copy evidence')
        recheck([review_pin]);deadline.check()
        process=monitor.run_owned(q['argv'],d,d/(name+'-monitor'),q['environment'],
          wall=210,overall_deadline=deadline.stop,rss_limit=p['bounds']['RSS_bytes'],
          output_limit=p['bounds']['output_bytes'],free_floor=p['bounds']['free_floor'],cleanup_deadline=deadline)
        result=dict(schema='si34-tnoc-native-copier-completion/2',plan=pin(path),root_review=review_pin,
                    phase=name,volume_before=before,process=process,passed=False,validation=None,error=None)
        try:
            process_checked(process,p);exact_files(d/(name+'-monitor'),PROCESS_ROLES)
            observed=load_json(d/(name+'-monitor/PROCESS.json'))
            need(observed['argv']==q['argv']and observed['environment']==q['environment']and
                 observed['cwd']==str(d)and observed['source_session_owned']is True,'actual process arguments')
            result['validation']=phase_checked(p,q,d,before);plan_checked(path,sha);recheck([review_pin])
            result['loaded_sources']=loaded_source_closure(p,d);deadline.check(post=True);result['passed']=True
        except BaseException as error:
            deadline.check(post=True);result['error']=(type(error).__name__+': '+str(error))[:4096]
        try:
            recheck([review_pin]);result['review_identity_unchanged']=True
        except BaseException as error:
            deadline.check(post=True);result['passed']=False;result['review_identity_unchanged']=False
            result['review_error']=(type(error).__name__+': '+str(error))[:4096]
        result['elapsed_seconds']=time.monotonic()-deadline.started
        deadline.check(post=True);monitor.publish(d/(name+'-COMPLETION.json'),result);deadline.check(post=True)
        return result


if __name__=='__main__':
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--plan',type=Path,required=True);ap.add_argument('--sha256',required=True)
    ap.add_argument('--phase',choices=('standard-copy','standard-reopen','lf-copy','lf-reopen'))
    ap.add_argument('--review',type=Path);ap.add_argument('--execute',action='store_true');a=ap.parse_args()
    if a.execute:
        need(a.phase is not None and a.review is not None,'explicit phase/root review required')
        r=execute(a.plan,a.sha256,a.phase,a.review);print(json.dumps({k:r[k]for k in('passed','phase','error')}));raise SystemExit(0 if r['passed']else 1)
    p=plan_checked(a.plan,a.sha256)
    print(json.dumps(dict(ARM_executed=False,validated=smallpin(a.plan),loaded_sources=loaded_source_closure(p,a.plan.absolute().parent))))
