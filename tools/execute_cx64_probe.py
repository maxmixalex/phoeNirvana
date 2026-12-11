#!/usr/bin/env python3
"""Prepare/explicitly run one narrow CX public SDK transfer or ordinary UI segment.

No installation, CPU injection, header conversion or CM parent is supported.
The --prepare path never creates NAND or executes a guest. Each execution needs
its own frozen request, one readonly owned media, and complete paired evidence.
"""
import argparse
import json
import os
from pathlib import Path
import resource
import shutil
import signal
import subprocess
import time

import cx64_probe_contract as c
import cx64_probe_evidence as audit
import cx64_cold_evidence as e
import execute_cx64_cold as cold
from verify_cx64_original_baseline import pin,require


def readonly_media(spec):
    c.pinned(spec);p=Path(spec['path'])
    require(not p.stat().st_mode&0o222 and p.stat().st_nlink==1,'parent media must be readonly and singly linked')


def parent_state(parent,a,admission_pin,depth=0):
    require(depth<64,'ordinary ancestry bound')
    r=c.load(parent)
    if parent==a['inputs']['cold_result']:
        return a['ordinary_parent'],r['summary'],None
    require(r['schema']=='cx64-public-probe-result/1' and r['model_segment_accepted'] is True and
            r['admission']==admission_pin and r['source_pins']==c.source_pins() and
            r['status']=='ACCEPTED_ORDINARY_PROBE_SEGMENT' and
            all(r.get(k) is v for k,v in c.SCOPE.items()),'not accepted same-scope CX ordinary parent')
    req=c.load(r['request']);validate_request(req,a,depth+1)
    require(req['admission']==admission_pin and r['source_pins']==req['source_pins'] and
            r['phase']==req['phase'],'parent request scope differs')
    inv=c.load(r['invocation'])
    require(inv['schema']=='cx64-public-probe-invocation/1' and inv['request']==r['request'] and
            inv['inputs']==req['roles'] and inv['parent']==req['parent'] and
            inv['source_pins']==req['source_pins'] and inv['argv']==req['argv'] and
            inv['environment']==req['environment'],'parent invocation differs')
    for spec in r['endpoint_evidence'].values():c.pinned(spec)
    for spec in r['paired_state'].values():c.pinned(spec)
    pair=r['paired_state'];out=Path(req['future_output'])
    require(pair['snapshot']==r['endpoint_evidence']['final.snp'] and pair['NAND']['path']==str(out/'media.owned.raw') and
            pair['NAND']['sha256']==r['delta']['final_sha256'],'parent pair binding differs')
    # Revalidate actual output bytes and contracts, not a saved acceptance flag.
    previous=c.load(req['parent']);ps=previous['summary']
    require(json.loads((out/'summary.json').read_text())==r['summary'],'parent summary changed')
    require(audit.clean_summary(r['summary'],req,ps,out)==r['ordinary_actions'],'parent actions differ')
    require(audit.trace(out/'trace.jsonl',ps)==r['trace'],'parent trace differs')
    require(audit.frames(out,req['events']['frames'])==r['timed_frames'],'parent timed frames differ')
    require(audit.audit(out/'nand.jsonl',r['delta'])==r['NAND_audit'],'parent audit differs')
    require(e.delta_identity(req['parent_pair']['NAND']['path'],out/'media.delta')==r['delta'],
            'parent delta reconstruction differs from its exact source')
    require(e.delta_identity(pair['NAND']['path'],out/'media.delta')['final_sha256']==pair['NAND']['sha256'],
            'parent materialized delta differs')
    memory,_=e.snapshot(pair['snapshot']['path'],pair['NAND']['path'],a['roles']['boot1']['path'],r['summary'],r['delta'])
    require(c.stopped(memory,Path(a['roles']['original_raw']['path']).read_bytes(),
                      Path(a['roles']['r914_resource']['path']).read_bytes())==r['stock_observation'],
            'parent stock code/VFS/r914 differs')
    del memory
    require(r['returncode']==0 and r['forced_stop'] is None and r['owned_media_unchanged_during_guest'] is True and
            r['source_inputs_unchanged'] is True,'parent runtime/source guard failed')
    readonly_media(pair['NAND']);c.pinned(parent)
    return pair,r['summary'],req['phase']


def make_request(admission,parent,phase,output,guest_us=90000000,events=None,a=None,depth=0,ui_review=None):
    ap=pin(admission);a=c.validate_admission(admission) if a is None else a
    parent=pin(parent);pair,summary,previous_phase=parent_state(parent,a,ap,depth)
    if phase=='upload':require(parent==a['inputs']['cold_result'],'upload starts from exact separately admitted cold endpoint')
    else:require(phase=='ui' and previous_phase in ('upload','ui'),'UI requires real exact ordinary PUT/GET ancestry')
    readonly_media(pair['NAND']);c.pinned(pair['snapshot'])
    events=c.events_checked(dict(keys=[],touches=[],frames=[]) if events is None else events,guest_us)
    output=Path(output).absolute()
    require(output==output.resolve() and output.parent.is_dir(),'canonical existing output parent required')
    review=c.ui_review(ui_review,parent,phase,guest_us,events)
    future=output/'execution';roles={**a['roles'],'probe':a['probe']}
    argv,env=c.shape(phase,roles,pair,future,guest_us,events)
    return dict(schema='cx64-public-probe-request/1',admission=ap,parent=parent,phase=phase,
        output=str(output),future_output=str(future),parent_pair=pair,parent_summary=summary,
        roles=roles,source_pins=c.source_pins(),guest_us=guest_us,events=events,UI_review=review,
        argv=argv,environment=env,limits=c.LIMITS,guest_executed=False,NAND_created=False,
        accepted_pair=None,execution_requires_separate_command=True,**c.SCOPE)


def validate_request(request,a=None,depth=0):
    require(request['schema']=='cx64-public-probe-request/1' and request['source_pins']==c.source_pins(),
            'request schema/frozen source differs')
    current=make_request(request['admission']['path'],request['parent']['path'],request['phase'],request['output'],
                         request['guest_us'],request['events'],a,depth,
                         request['UI_review']['path'] if request['UI_review'] else None)
    require(current==request,'exact admission/parent/input/source/argv/env/bounds differ')
    return current


def copy_media(parent,child):
    readonly_media(parent)
    with open(parent['path'],'rb') as src,child.open('xb') as out:
        shutil.copyfileobj(src,out,65536);out.flush();os.fsync(out.fileno())
    child.chmod(0o444)
    actual=pin(child);source=Path(parent['path']).stat();dest=child.stat()
    require(actual['bytes']==parent['bytes'] and actual['sha256']==parent['sha256'] and dest.st_nlink==1 and
            (dest.st_dev,dest.st_ino)!=(source.st_dev,source.st_ino),'owned child copy identity differs')
    c.pinned(parent)
    return actual


def run_process(argv,env,out):
    # Same cold resource contract, recursively counting optional frame output.
    start=time.monotonic();peak=0;forced=None
    def limit_file():resource.setrlimit(resource.RLIMIT_FSIZE,(c.LIMITS['individual_file_bytes'],)*2)
    with (out/'model.log').open('xb') as log:
        proc=subprocess.Popen(argv,env=env,stdout=log,stderr=subprocess.STDOUT,
                              preexec_fn=limit_file,start_new_session=True)
        try:
            while proc.poll() is None:
                try:
                    rows=Path(f'/proc/{proc.pid}/status').read_text().splitlines()
                    peak=max(peak,next((int(x.split()[1]) for x in rows if x.startswith('VmRSS:')),0))
                except FileNotFoundError:pass
                if peak>c.LIMITS['rss_KiB']:forced='RSS bound'
                if time.monotonic()-start>330:forced='330-second external wall bound'
                if shutil.disk_usage(out).free<c.LIMITS['remaining_free_bytes']:forced='1050 MiB remaining-space bound'
                if sum(p.stat().st_size for p in out.rglob('*') if p.is_file())>c.LIMITS['output_bytes']:forced='output-size bound'
                if forced:
                    os.killpg(proc.pid,signal.SIGTERM)
                    try:proc.wait(timeout=3)
                    except subprocess.TimeoutExpired:os.killpg(proc.pid,signal.SIGKILL);proc.wait()
                    break
                time.sleep(.1)
        except BaseException:
            if proc.poll() is None:os.killpg(proc.pid,signal.SIGKILL);proc.wait()
            raise
        rc=proc.wait()
    elapsed=time.monotonic()-start
    if elapsed>330 and forced is None:forced='330-second total process wall bound'
    return dict(returncode=rc,forced_stop=forced,wall_seconds=elapsed,peak_RSS_KiB=peak,model_process_started=True)


def execute(request_path,request):
    out=Path(request['future_output']);child=out/'media.owned.raw';checks=[];created_output=False
    result=dict(schema='cx64-public-probe-result/1',request=pin(request_path),admission=request['admission'],
        phase=request['phase'],source_pins=request['source_pins'],limits=c.LIMITS,
        model_segment_accepted=False,paired_state=None,status='NOT_ACCEPTED',guest_executed=False,
        original_cold_RESULT_modified=False,probe_semantics_or_dialog_verified=False,
        normal_stock_return_verified=False,**c.SCOPE)
    try:
        validate_request(request)
        require(not out.exists(),'new execution directory required')
        checks.append(cold.check_space(out.parent,c.LIMITS['initial_free_bytes'],'1400 MiB initial'))
        out.mkdir(mode=0o700);created_output=True
        before=copy_media(request['parent_pair']['NAND'],child)
        checks.append(cold.check_space(out,c.LIMITS['before_guest_free_bytes'],'1200 MiB before guest'))
        if request['events']['frames']:(out/'frames').mkdir()
        validate_request(request);c.pinned(result['request'])
        checks.append(cold.check_space(out,c.LIMITS['before_guest_free_bytes'],'1200 MiB immediately before guest'))
        inv=dict(schema='cx64-public-probe-invocation/1',request=result['request'],inputs=request['roles'],
            parent=request['parent'],source_pins=request['source_pins'],argv=request['argv'],environment=request['environment'],
            owned_media_before=before,resource_checks=checks,CPU_or_RAM_injection=False,snapshot_header_rewritten=False)
        cold.write_new(out/'EXECUTION.json',inv);result['invocation']=pin(out/'EXECUTION.json')
        result.update(run_process(request['argv'],cold.sanitized_environment(request['environment']),out))
        if (out/'summary.json').exists():
            result['summary']=json.loads((out/'summary.json').read_text());result['guest_executed']=result['summary'].get('instructions',0)>0
        result['owned_media_unchanged_during_guest']=pin(child)==before
        validate_request(request);c.pinned(result['request']);result['source_inputs_unchanged']=True
        require(result['returncode']==0 and result['forced_stop'] is None and
                result['owned_media_unchanged_during_guest'],'runtime/readonly/budget guard failed')
        names=['summary.json','trace.jsonl','nand.jsonl','media.delta','final.snp','final.ppm','model.log']
        if request['phase']=='upload':names.append('probe.readback.tns')
        endpoint={name:pin(out/name) for name in names}
        for p in sorted((out/'frames').glob('*')) if (out/'frames').exists() else []:endpoint[str(p.relative_to(out))]=pin(p)
        result['ordinary_actions']=audit.clean_summary(result['summary'],request,request['parent_summary'],out)
        result['trace']=audit.trace(out/'trace.jsonl',request['parent_summary'])
        result['timed_frames']=audit.frames(out,request['events']['frames'])
        delta=e.delta_identity(child,out/'media.delta');require(delta['base_sha256']==before['sha256'],'delta base differs')
        result['delta']=delta;result['NAND_audit']=audit.audit(out/'nand.jsonl',delta)
        memory,layout=e.snapshot(out/'final.snp',child,request['roles']['boot1']['path'],result['summary'],delta)
        result['snapshot_structure']=layout
        result['stock_observation']=c.stopped(memory,Path(request['roles']['original_raw']['path']).read_bytes(),
                                             Path(request['roles']['r914_resource']['path']).read_bytes())
        del memory
        ppm=(out/'final.ppm').read_bytes()
        require(ppm.startswith(b'P6\n320 240\n255\n') and len(ppm)==230415,'complete final frame required')
        result['frame_for_direct_review']=endpoint['final.ppm']
        for spec in endpoint.values():c.pinned(spec)
        checks.append(cold.check_space(out,c.LIMITS['remaining_free_bytes'],'1050 MiB before materialization'))
        cold.write_new(out/'MATERIALIZATION-INTENT.json',dict(schema='cx64-probe-materialization-intent/1',
            owned_base=before,delta=endpoint['media.delta'],expected_final_sha256=delta['final_sha256'],accepted=False))
        final=e.apply_validated_delta(child,out/'media.delta',delta)
        validate_request(request);c.pinned(result['request'])
        for spec in endpoint.values():c.pinned(spec)
        result.update(endpoint_evidence=endpoint,paired_state=dict(snapshot=pin(out/'final.snp'),NAND=final),
            model_segment_accepted=True,status='ACCEPTED_ORDINARY_PROBE_SEGMENT')
    except (ValueError,OSError,KeyError,TypeError,json.JSONDecodeError,EOFError) as error:
        result.update(failure=str(error),status='NOT_ACCEPTED',model_segment_accepted=False,paired_state=None)
    result['resource_checks']=checks
    result['owned_output_created']=created_output
    if created_output:
        result['artifacts']=[pin(p) for p in sorted(out.rglob('*')) if p.is_file()]
        cold.write_new(out/'RESULT.json',result)
    return result


def main():
    p=argparse.ArgumentParser(description=__doc__);sub=p.add_subparsers(dest='command',required=True)
    a=sub.add_parser('admit')
    for name in ('cold-result','home-review','recovery-proof','probe-build','output'):a.add_argument('--'+name,type=Path,required=True)
    a=sub.add_parser('prepare')
    for name in ('admission','parent','output'):a.add_argument('--'+name,type=Path,required=True)
    a.add_argument('--phase',choices=('upload','ui'),required=True);a.add_argument('--guest-us',type=int,default=90000000)
    a.add_argument('--events',type=Path);a.add_argument('--ui-review',type=Path)
    a=sub.add_parser('execute');a.add_argument('--request',type=Path,required=True)
    a=p.parse_args()
    if a.command=='admit':
        v=c.make_admission(a.cold_result,a.home_review,a.recovery_proof,a.probe_build)
        cold.write_new(a.output,v);print(json.dumps(dict(admission=pin(a.output),guest_executed=False)))
    elif a.command=='prepare':
        ev=json.loads(a.events.read_text()) if a.events else None
        r=make_request(a.admission,a.parent,a.phase,a.output,a.guest_us,ev,ui_review=a.ui_review)
        out=Path(r['output']);out.mkdir();cold.write_new(out/'REQUEST.json',r)
        print(json.dumps(dict(request=pin(out/'REQUEST.json'),guest_executed=False,NAND_created=False)))
    else:
        path=a.request.resolve(strict=True);r=json.loads(path.read_text())
        require(path==Path(r['output'])/'REQUEST.json','request location differs')
        validate_request(r);v=execute(path,r)
        print(json.dumps(dict(status=v['status'],result=str(Path(r['future_output'])/'RESULT.json') if v['owned_output_created'] else None,
                              model_segment_accepted=v['model_segment_accepted'])))

if __name__=='__main__':main()
