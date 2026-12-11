#!/usr/bin/env python3
"""Prepare/validate the independently reviewed guarded Boot2 observation.

Execution is a separate option requiring an exact external review record and
all original resource gates. Preparing/tests never launch firmware or copy NAND.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import resource
import shutil
import stat
import subprocess
import time

from plan_cm_boot2_dma import prepare as old_host_prepare,WATCH_WORDS
from si34_cold_dma_observe import scan_delta,audit_report,snapshot_delta_match,FREE_GATE,FILE_BOUND,OUTPUT_BOUND,MIB
from cm_prefetch_contract import verify_build,trace_contract,snapshot_cpu,PROFILE,RANGES
from si34_reset_run import pin
from validate_si34_usb_cable_model import check,exact


def write(path,value):
    with Path(path).open('x')as f:json.dump(value,f,indent=2);f.write('\n');f.flush();os.fsync(f.fileno())


def tool_tree():
    repo=Path(__file__).resolve().parents[1];rows=[]
    for root in (repo/'tools',repo/'host/phoeplatform'):
        for p in sorted(root.rglob('*.py')):
            check(not p.is_symlink(),'tool source symlink')
            r=pin(p);rows.append(dict(relative=str(p.relative_to(repo)),bytes=r['bytes'],sha256=r['sha256']))
    digest=hashlib.sha256(json.dumps(rows,sort_keys=True,separators=(',',':')).encode()).hexdigest()
    return dict(root=str(repo),python_source_files=len(rows),sha256=digest)


def prepare(workspace,output,build,components):
    w=workspace.resolve();out=output.resolve()
    old=old_host_prepare(w,out);model=verify_build(build,components)
    argv=list(old['proposed_argv']);argv[0]=model['binary']['path'];i=argv.index('--stop-pc');del argv[i:i+2]
    for lo,hi in RANGES:argv+=['--fetch-allow',hex(lo),hex(hi)]
    roles=dict(old['roles']);roles['model']=model['binary']
    for r in roles.values():exact(r)
    check(len(old['child'].encode())<512,'snapshot child path too long')
    boot1=Path(roles['boot1']['path']).read_bytes();opcodes={}
    for i,v in enumerate(argv):
        if v=='--watch-pc':
            pc=int(argv[i+1],0)
            opcodes[pc]=WATCH_WORDS[pc]if pc in WATCH_WORDS else int.from_bytes(boot1[pc:pc+4],'little')
    return dict(schema='cm-prefetch-Boot2-execution-plan/1',workspace=str(w),model=model,
        source_observation=old['source_observation'],roles=roles,argv=argv,environment=old['environment'],
        future_output=old['future_output'],child=old['child'],resource_limits=old['resource_limits'],
        expected_watch_opcodes=[dict(pc=pc,opcode=v)for pc,v in sorted(opcodes.items())],
        allow_ranges=RANGES,profile=PROFILE,tool_source_tree=tool_tree(),
        guest_executed=False,NAND_copied=False,GPIO_fix_included=False,
        phase_full_raw_exports=False,resume_allowed=False,source_model_hardware_semantics_changed=False,
        source_model_host_observation_changed=True,whole_model_admission=False,
        external_execution_review_required=True,
        range_semantics='Virtual instruction fetch interval must fit wholly within one original-ROM/Boot2 window; all other addresses stop before alignment/fetch. This is not physical-address or opcode-identity enforcement.',
        original_Boot1_plan_and_executor_modified=False)


def validate_request(path):
    p=json.loads(path.read_text())
    check(p['schema']=='cm-prefetch-Boot2-execution-plan/1','new executor schema required')
    expected=prepare(Path(p['workspace']),path.parent,Path(p['model']['build']['path']),Path(p['model']['tests']['path']))
    check(expected==p,'request/source/model/tools/argv/environment changed')
    return p


def execution_review(path,request_path,request):
    check(path is not None,'independent execution review required before output creation')
    review=json.loads(Path(path).read_text())
    expected=dict(schema='cm-prefetch-Boot2-execution-review/1',request=pin(request_path),
        build=request['model']['build'],components=request['model']['tests'],reviewed_by='/root',
        source_and_contract_reviewed=True,one_bounded_cold_observation_authorized=True,
        physical_execution_authorized=False,GPIO_fix_included=False,whole_system_qualified=False)
    check(review==expected,'exact independent source/contract execution review missing')
    return pin(path)


def execute(request_path,review_path):
    request=validate_request(request_path)
    review=execution_review(review_path,request_path,request)
    out=Path(request['future_output']);child=Path(request['child']);source=Path(request['roles']['source_NAND']['path'])
    check(not out.exists(),'execution output already exists; no files changed')
    check(shutil.disk_usage(out.parent).free>=FREE_GATE,'2200 MiB start gate')
    check(stat.S_ISREG(source.lstat().st_mode)and not(source.stat().st_mode&0o222),'readonly regular source required')
    # All preflight gates above precede ownership or file creation.
    out.mkdir();result=dict(schema='cm-prefetch-Boot2-observation/1',request=pin(request_path),
        execution_review=review,observation_complete=False,model_segment_accepted=False,
        final_snapshot_resume_qualified=False,controller_subtype_established=False,
        whole_system_qualified=False,physical_execution=False,GPIO_fix_included=False)
    proc=None
    try:
        source_fd=os.open(source,os.O_RDONLY|os.O_NOFOLLOW)
        with os.fdopen(source_fd,'rb')as src,child.open('xb')as dst:
            before=os.fstat(src.fileno());h=hashlib.sha256();copied=0
            for block in iter(lambda:src.read(MIB),b''):
                dst.write(block);h.update(block);copied+=len(block)
            dst.flush();os.fsync(dst.fileno());after=os.fstat(src.fileno())
            check((before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns,before.st_ctime_ns)==
                  (after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns),'source changed during copy')
        check(copied==request['roles']['source_NAND']['bytes']and h.hexdigest()==request['roles']['source_NAND']['sha256'],'independent child copy differs')
        child.chmod(0o444);child_pin=pin(child)
        check((source.stat().st_dev,source.stat().st_ino)!=(child.stat().st_dev,child.stat().st_ino),'source/child inode alias')
        result.update(child=child_pin,source_inode=[source.stat().st_dev,source.stat().st_ino],child_inode=[child.stat().st_dev,child.stat().st_ino])
        for r in request['roles'].values():exact(r)
        env={k:v for k,v in os.environ.items()if not k.startswith(('PN_','PNR_'))and k!='LD_PRELOAD'}
        env.update(request['environment'])
        write(out/'LAUNCH.json',dict(request=pin(request_path),review=review,argv=request['argv'],environment=request['environment'],child=child_pin))
        start=time.monotonic();peak=0;forced=None
        def limits():
            resource.setrlimit(resource.RLIMIT_FSIZE,(FILE_BOUND,FILE_BOUND))
            resource.setrlimit(resource.RLIMIT_CORE,(0,0))
        with(out/'model.log').open('xb')as log:
            proc=subprocess.Popen(request['argv'],env=env,stdout=log,stderr=subprocess.STDOUT,preexec_fn=limits)
            while proc.poll()is None:
                try:
                    rows=Path(f'/proc/{proc.pid}/status').read_text().splitlines()
                    peak=max(peak,next((int(x.split()[1])for x in rows if x.startswith('VmRSS:')),0))
                except FileNotFoundError:pass
                if peak>768*1024:forced='RSS bound'
                if time.monotonic()-start>120:forced='external wall bound'
                if shutil.disk_usage(out).free<1050*MIB:forced='remaining disk bound'
                if sum(p.stat().st_size for p in out.iterdir()if p.is_file())>OUTPUT_BOUND:forced='output threshold'
                if forced:
                    proc.terminate()
                    try:proc.wait(timeout=3)
                    except subprocess.TimeoutExpired:proc.kill();proc.wait()
                    break
                time.sleep(.1)
            rc=proc.wait()
        result.update(returncode=rc,forced_stop=forced,peak_RSS_KiB=peak,wall_seconds=time.monotonic()-start)
        check(not forced and rc in (0,4,5,6),'model process/resource failure')
        result['inputs_unchanged']=all(pin(r['path'])==r for r in request['roles'].values())
        result['child_unchanged']=pin(child)==child_pin
        check(result['inputs_unchanged']and result['child_unchanged'],'source/child changed')
        summary=json.loads((out/'summary.json').read_text());result['summary']=summary
        expected_exit={'usb-pmu-gate-fault':4,'pl022-model-fault':5,'pwm-register-model-fault':6}.get(summary['stop_reason'],0)
        check(rc==expected_exit,'model stop/exit disagree')
        result['trace']=trace_contract(out/'trace.jsonl',summary,{r['pc']:r['opcode']for r in request['expected_watch_opcodes']})
        with child.open('rb')as src,(out/'media.delta').open('rb')as delta:result['media']=scan_delta(src,delta)
        check(result['media']['before_SHA256']==child_pin['sha256'],'child changed during delta comparison')
        result['audit']=audit_report(out/'nand.jsonl',result['media'])
        result['snapshot']=snapshot_delta_match(out/'final.snp',child,result['media'],summary)
        result['snapshot_CPU']=snapshot_cpu(out/'final.snp',result['snapshot'],summary,request['model']['arm_layout'])
        # Input identities and complete tool/model transform are checked again
        # after export. No final media is materialized or made writable.
        check(validate_request(request_path)==request,'request changed during observation')
        exact(review)
        check(pin(child)==child_pin,'child changed during verification')
        result['observation_complete']=True
    except Exception as e:
        if proc is not None and proc.poll()is None:
            proc.terminate()
            try:proc.wait(timeout=3)
            except subprocess.TimeoutExpired:proc.kill();proc.wait()
        result['failure']=str(e)
    result['artifacts']=[pin(p)for p in sorted(out.iterdir())if p.is_file()]
    write(out/'RESULT.json',result)
    return result


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--workspace',type=Path);ap.add_argument('--output',type=Path)
    ap.add_argument('--build',type=Path);ap.add_argument('--components',type=Path)
    ap.add_argument('--validate',type=Path);ap.add_argument('--execute-request',type=Path)
    ap.add_argument('--execution-review',type=Path)
    a=ap.parse_args()
    if a.execute_request:
        check(all(x is None for x in (a.workspace,a.output,a.build,a.components,a.validate)),'execute accepts frozen request/review only')
        r=execute(a.execute_request.resolve(strict=True),a.execution_review)
        print(json.dumps(dict(observation_complete=r['observation_complete'],model_segment_accepted=False)))
        return 0 if r['observation_complete'] else 1
    elif a.validate:
        check(all(x is None for x in (a.workspace,a.output,a.build,a.components,a.execution_review)),'validate accepts frozen request only')
        validate_request(a.validate.resolve(strict=True));print(json.dumps(dict(valid=True,guest_executed=False)))
    else:
        check(all(x is not None for x in (a.workspace,a.output,a.build,a.components))and a.execution_review is None,'prepare needs workspace/output/build/components')
        p=prepare(a.workspace,a.output,a.build,a.components);a.output.mkdir(parents=True,exist_ok=False)
        write(a.output/'REQUEST.json',p);print(json.dumps(dict(request=pin(a.output/'REQUEST.json'),guest_executed=False,NAND_copied=False)))


if __name__=='__main__':raise SystemExit(main())
