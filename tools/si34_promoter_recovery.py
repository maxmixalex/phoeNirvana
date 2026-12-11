#!/usr/bin/env python3
"""Fresh Boot1 observation of one exact forensic promotion media; no CPU resume."""
import argparse,gzip,json,os,shutil,subprocess,sys,time
from pathlib import Path
TOOLS=Path(__file__).resolve().parent
sys.path[:0]=[str(TOOLS),str(TOOLS/'si34_launcher_handoff'),str(TOOLS.parent/'host')]
from si34_launcher_manifest import check,read_json,pinned,file_pin
from si34_lifecycle_stock import apply_delta
from promotion_recovery import source,cold_command,cold_environment,stock_observation,validate_anchor,COLD_SCHEMA,ANCHOR_SCHEMA

def write(path,obj):
    with path.open('x')as f:json.dump(obj,f,indent=2);f.write('\n')

def run(a):
    admission=source(a.reconstruction,a.inventory,a.build)
    original=pinned(admission['source_media'],138412032)
    out=a.output.resolve();check(not out.exists(),'output already exists')
    check(shutil.disk_usage(out.parent).free>1400*1024*1024,'copy resource window')
    out.mkdir();child=out/'media.child.raw'
    with original.open('rb')as src,child.open('xb')as dst:
        shutil.copyfileobj(src,dst,65536);dst.flush();os.fsync(dst.fileno())
    preimage=file_pin(child)
    check(all(preimage[k]==admission['source_media'][k]for k in ('bytes','sha256')) and
          (child.stat().st_dev,child.stat().st_ino)!=(original.stat().st_dev,original.stat().st_ino), 'independent exact child required')
    child.chmod(0o444);roles=admission['roles'];argv=cold_command(roles,child,out);environment=cold_environment(roles,child,out)
    # Freeze every locally imported Python source used by this exact runner.
    sources=[]
    for module in list(sys.modules.values()):
        p=Path(getattr(module,'__file__','')or'/nonexistent')
        if p.suffix=='.py' and p.is_file() and p.resolve().is_relative_to(TOOLS.parent):sources.append(file_pin(p))
    sources=sorted({x['path']:x for x in sources}.values(),key=lambda x:x['path'])
    for spec in sources:
        relative=Path(spec['path']).relative_to(TOOLS.parent);target=out/'executed-source'/relative
        target.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(spec['path'],target)
        check(all(file_pin(target)[k]==spec[k]for k in ('bytes','sha256')),'source freeze differs')
    inputs=dict(roles,runner=file_pin(Path(__file__)))
    plan=dict(schema='si34-promoter-forensic-cold-plan/1',source=admission,inputs=inputs,source_pins=sources,
        expected_task_child=preimage,run_directory=str(out),argv=argv,environment=environment,
        guest_executed=False,physical_execution_allowed=False,CPU_RAM_controller_fresh=True,
        snapshot_input=None,payload_input=None,ordinary_input_events=[],forensic_source_not_accepted_pair=True)
    write(out/'PLAN.json',plan)
    check(shutil.disk_usage(out).free>1200*1024*1024,'execution resource window')
    write(out/'EXECUTION.json',dict(schema='si34-promoter-forensic-cold-invocation/1',plan=file_pin(out/'PLAN.json'),
        inputs=inputs,source=admission,source_pins=sources,argv=argv,environment=environment))
    env={k:v for k,v in os.environ.items()if not k.startswith(('PN_','PNR_'))and k!='LD_PRELOAD'};env.update(environment)
    started=time.monotonic();peak=0;forced=None
    with (out/'model.log').open('xb')as log:
        proc=subprocess.Popen(argv,env=env,stdout=log,stderr=subprocess.STDOUT)
        while proc.poll()is None:
            try:
                lines=Path(f'/proc/{proc.pid}/status').read_text().splitlines()
                peak=max(peak,next((int(x.split()[1])for x in lines if x.startswith('VmRSS:')),0))
            except FileNotFoundError:pass
            if peak>768*1024:forced='RSS bound exceeded'
            if time.monotonic()-started>360:forced='external wall bound exceeded'
            if shutil.disk_usage(out).free<1050*1024*1024:forced='remaining disk bound exceeded'
            if forced:
                proc.terminate()
                try:proc.wait(timeout=3)
                except subprocess.TimeoutExpired:proc.kill();proc.wait()
                break
            time.sleep(.1)
        rc=proc.wait()
    summary=read_json(out/'summary.json')if(out/'summary.json').exists()else None
    unchanged=all(file_pin(x['path'])==x for x in sources+list(inputs.values())) and file_pin(original)==admission['source_media']
    try:unchanged=unchanged and source(a.reconstruction,a.inventory,a.build)==admission
    except (ValueError,OSError,KeyError):unchanged=False
    child_unchanged=file_pin(child)==preimage
    events=[json.loads(x)for x in (out/'nand.jsonl').read_text().splitlines()]if(out/'nand.jsonl').exists()else[]
    coverage=any(x['kind']=='audit-coverage'and x.get('complete')and not x.get('overflow')for x in events)
    intents=[];commits=[];pending=None;ordered=True
    for e in events:
        if e['kind']=='mutation-intent':ordered&=pending is None;pending=e;intents.append(e)
        elif e['kind']=='mutation-committed':
            ordered&=pending is not None and e['row']==pending['row'] and e['seq']==pending['seq']+1
            pending=None;commits.append(e)
    ordered&=pending is None and len(intents)==len(commits)
    clean=bool(rc==0 and forced is None and summary and summary['stop_reason']=='guest-time-limit' and
        not summary['usb_actions']and not summary['unsupported_accesses']and not any(summary['fault_state'].values()))
    materialized=None
    if clean and unchanged and child_unchanged and coverage and ordered:
        check(sum(x['kind']=='delta-export-complete'for x in events)==1,'missing complete cold delta')
        child.chmod(0o600);materialized=apply_delta(child,out/'media.delta');child.chmod(0o444)
    result=dict(schema=COLD_SCHEMA,plan=file_pin(out/'PLAN.json'),invocation=file_pin(out/'EXECUTION.json'),
        source=admission,returncode=rc,forced_stop=forced,elapsed_seconds=time.monotonic()-started,peak_RSS_KiB=peak,
        summary=summary,clean_model_segment=clean,source_inputs_unchanged=unchanged,child_unchanged_during_guest=child_unchanged,
        NAND_audit_complete=coverage,NAND_intent_commit_order_valid=ordered,NAND_mutation_intents=len(intents),NAND_commits=len(commits),
        materialized_media=materialized,paired_state=dict(snapshot=file_pin(out/'final.snp'),NAND=file_pin(child))if materialized else None,
        model_segment_accepted=False,stock_code_VFS_verified=False,stock_endpoint_error=None,stock_observation=None,
        failed_parent_accepted=False,failed_CPU_resumed=False,actual_Boot1_entry=0,physical_hardware=False,
        model_log=file_pin(out/'model.log'),
        UI_visual_outcome='requires independent final frame inspection',ordinary_installer_recovery_completed=False)
    if materialized:
        try:
            build=read_json(a.build);launcher=read_json(pinned(build['inputs']['launcher_build'],1024*1024))
            result['stock_observation']=stock_observation(result,launcher)
            log=(out/'model.log').read_text(errors='replace')
            banners=['Boot Loader Stage 1 (3.00.99)','Boot Loader Stage 2 (3.10.16)','System build date: Aug 14 2011, 10:56:18']
            check(all(x in log for x in banners),'original cold boot banners missing')
            result['actual_boot_banners']=banners;result['stock_code_VFS_verified']=True;result['model_segment_accepted']=True
        except (ValueError,OSError,KeyError)as error:result['stock_endpoint_error']=str(error)
    write(out/'RESULT.json',result)
    for name in ('trace.jsonl','nand.jsonl'):
        p=out/name
        if p.exists():
            with p.open('rb')as src,(out/(name+'.gz')).open('xb')as dst:
                with gzip.GzipFile(fileobj=dst,mode='wb',compresslevel=6,mtime=0)as stream:shutil.copyfileobj(src,stream,65536)
            p.unlink()
    print(json.dumps(dict(result=file_pin(out/'RESULT.json'),accepted=result['model_segment_accepted'],stock_endpoint_error=result['stock_endpoint_error'],paired_state=result['paired_state'])))

def finalize(a):
    result=read_json(a.result);check(result['schema']==COLD_SCHEMA and result['model_segment_accepted'],'unaccepted cold endpoint')
    anchor=dict(schema=ANCHOR_SCHEMA,source=result['source'],cold_result=file_pin(a.result),
        stock_observation=result['stock_observation'],visual_review=file_pin(a.review),
        fault_CPU_never_resumed=True,old_fault_remains_false=True,staged_GET_is_ancestry_only=True,
        allows_only_exact_r6_ordinary_upload_and_UI=True,hardware_admitted=False)
    # Validate before publishing, using a temporary small anchor only.
    temp=a.output.with_name(a.output.name+'.checking');write(temp,anchor)
    try:validate_anchor(temp,anchor['source']['new_build']);check(not a.output.exists(),'anchor output exists');os.replace(temp,a.output)
    finally:
        if temp.exists():temp.unlink()
    print(json.dumps(file_pin(a.output)))

def main():
    ap=argparse.ArgumentParser(description=__doc__);sub=ap.add_subparsers(dest='command',required=True)
    p=sub.add_parser('run')
    for name in ('reconstruction','inventory','build','output'):p.add_argument('--'+name,type=Path,required=True)
    p=sub.add_parser('finalize')
    for name in ('result','review','output'):p.add_argument('--'+name,type=Path,required=True)
    a=ap.parse_args();(run if a.command=='run'else finalize)(a)
if __name__=='__main__':main()
