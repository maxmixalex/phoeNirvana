#!/usr/bin/env python3
"""Explicit one-segment diagnostic ordinary executor; default is validate only.

One independent readonly COW child, existing119a model and unchanged native
330s/12B limits. No automatic retry, following UI action or installed schema
conversion. Host errors always clean the owned process group before returning.
"""
import argparse
import fcntl
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import time

import si34_diagnostic_ordinary_provenance_r2 as c
from si34_diagnostic_after_log import pin, checked, check, read, exact
from standard_cold_evidence import delta_identity, audit_rows, read_rows, initial_dirty_blocks, delta_records
from live_model_profile import cp15_coverage


def group_rss(pgid):
    total=0
    for path in Path('/proc').glob('[0-9]*/stat'):
        try:
            fields=path.read_text().rsplit(')',1)[1].split()
            if int(fields[2])!=pgid:continue
            status=(path.parent/'status').read_text().splitlines()
            total+=next((int(line.split()[1])for line in status if line.startswith('VmRSS:')),0)
        except(FileNotFoundError,ProcessLookupError):pass
    return total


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


def monitor(plan,out,env):
    proc=None;peak=0;forced=None;start=time.monotonic()
    try:
        with(out/'model.log').open('xb')as log:
            proc=subprocess.Popen(plan['argv'],env=env,stdout=log,stderr=subprocess.STDOUT,start_new_session=True)
            while True:
                peak=max(peak,group_rss(proc.pid))
                if peak>768*1024:forced='owned process group RSS bound'
                if time.monotonic()-start>360:forced='external wall bound'
                if shutil.disk_usage(out).free<1050*1024**2:forced='remaining disk bound'
                for name,spec in c.output_roles(plan).items():
                    path=Path(spec['path'])
                    if path.exists()and path.stat().st_size>spec['max_bytes']:forced='output bound: '+name
                rc=proc.poll()
                if rc is not None or forced:break
                time.sleep(.1)
            if forced:stop_group(proc)
            rc=proc.wait(timeout=3)
    finally:
        if proc is not None:stop_group(proc)
    return dict(returncode=rc,forced_stop=forced,elapsed_seconds=time.monotonic()-start,peak_RSS_KiB=peak,
                owned_group_terminated_and_reaped=True)


def stat_identity(s):
    return [s.st_dev,s.st_ino,s.st_mode,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns]


def apply_owned_delta(child,path,delta):
    check(child.stat().st_nlink==1 and pin(child)['sha256']==delta['source_sha256'],'owned child changed/aliased')
    child.chmod(0o600)
    try:
        with child.open('r+b')as output,path.open('rb')as changes:
            for index,data in delta_records(changes):output.seek(index*135168);output.write(data)
            output.flush();os.fsync(output.fileno())
    finally:child.chmod(0o444)
    check(pin(child)['sha256']==delta['final_sha256'],'materialized delta hash differs')


def run(path,execute=False):
    check(execute is True,'explicit --execute-diagnostic-provenance-r2-model required')
    c.build_plan.safe_host();plan_pin=pin(path);plan=c.validate_plan(path)
    out=c.fresh(plan['run_directory']);check(out.parent.is_dir(),'existing output parent required')
    check(shutil.disk_usage(out.parent).free>1400*1024**2,'1400 MiB copy gate')
    source=checked(plan['parent_pair']['NAND']);source_stat=stat_identity(source.stat());child=out/'media.child.raw'
    check(source.stat().st_mode&0o222==0,'readonly source required')
    before=[plan_pin,plan['revision'],plan['parent'],plan['review'],*plan['inputs'].values(),plan['parent_pair']['NAND'],
            *plan['source']['files'],*plan['source']['postbuild_admission'].values()]
    if plan['production_BOOT']:before.append(plan['production_BOOT'])
    for ref in before:checked(ref)
    out.mkdir()
    try:
        with source.open('rb')as original:
            fcntl.flock(original.fileno(),fcntl.LOCK_SH|fcntl.LOCK_NB)
            check(stat_identity(os.fstat(original.fileno()))==source_stat,'source changed before copy')
            with child.open('xb')as dst:
                shutil.copyfileobj(original,dst,65536);dst.flush();os.fsync(dst.fileno())
            child.chmod(0o444)
            check(pin(child)==plan['expected_child']and pin(source)==plan['parent_pair']['NAND']and
                  stat_identity(source.stat())==stat_identity(os.fstat(original.fileno()))==source_stat and
                  child.stat().st_nlink==1 and
                  (child.stat().st_dev,child.stat().st_ino)!=(source.stat().st_dev,source.stat().st_ino),
                  'independent child/source identity differs')
            check(shutil.disk_usage(out).free>1200*1024**2,'1200 MiB start gate')
            c.write_new(out/'EXECUTION.json',dict(schema=c.INVOCATION,plan=plan_pin,inputs=plan['inputs'],
                source=plan['source'],argv=plan['argv'],environment=plan['environment'],child_before=plan['expected_child'],
                runner=pin(__file__)))
            check(pin(path)==plan_pin and exact(c.source_tree(),plan['source']),'last source/plan check')
            env={k:v for k,v in os.environ.items()if not k.startswith(('PN_','PNR_','SI2_'))and k!='LD_PRELOAD'}
            env.update(plan['environment'])
            process=monitor(plan,out,env)
            stable=all(pin(ref['path'])==ref for ref in before)and stat_identity(source.stat())==source_stat and \
                   stat_identity(os.fstat(original.fileno()))==source_stat
            child_stable=pin(child)==plan['expected_child']and child.stat().st_nlink==1
            summary=read(out/'summary.json')if(out/'summary.json').exists()else None
            value=dict(schema=c.RESULT,plan=plan_pin,invocation=pin(out/'EXECUTION.json'),**process,summary=summary,
                source_inputs_unchanged=stable,child_unchanged_during_guest=child_stable,clean_model_segment=False,
                diagnostic_only=True,production_acceptance_inherited=False,physical_hardware=False,
                guest_registers_or_PC_changed=False,model_segment_accepted=False,upload_and_GET_accepted=False,
                paired_state=None,actual_native_NULL_observed=False,ordinary_second_save_retry_qualified=False,
                new_installation_allowed=False,whole_system_accepted=False)
            c.write_new(out/'PROCESS-RESULT.json',value)
            check(process['returncode']==0 and process['forced_stop']is None and stable and child_stable,
                  'failed process/source retained without materialization')
            check(process['elapsed_seconds']<=360,'completed model exceeded external bound')
            c.summary_check(summary,plan)
            # All existing admission evidence is recomputed before committing
            # COW output; the prior frozen input remains open and untouched.
            check(exact(c.validate_plan(path),plan),'postguest diagnostic plan no longer admitted')
            delta=delta_identity(source,out/'media.delta')
            check(delta['source_sha256']==plan['parent_pair']['NAND']['sha256'],'source/delta changed')
            audit=audit_rows(read_rows(out/'nand.jsonl'),delta,cp15_coverage,False,
                             initial_dirty_blocks(plan['inputs']['snapshot']['path']))
            apply_owned_delta(child,out/'media.delta',delta)
            value.update(clean_model_segment=True,paired_state=dict(snapshot=pin(out/'final.snp'),NAND=pin(child)),
                         NAND_audit_complete=True,NAND_intent_commit_order_valid=True,CP15_audit_coverage=audit['CP15'])
            c.write_new(out/'OBSERVED-PAIR.json',value)
            proof=c.process_evidence(plan,value)
            check(all(pin(ref['path'])==ref for ref in before)and stat_identity(source.stat())==source_stat and
                  stat_identity(os.fstat(original.fileno()))==source_stat and
                  exact(c.source_tree(),plan['source']),'final source identity changed')
            final=dict(value,model_segment_accepted=True,upload_and_GET_accepted=plan['phase']=='upload',
                       original_inputs_still_unchanged=True,independent_evidence=proof,
                       UI_visual_outcome='requires independent actual frame inspection',
                       metadata_ancestry_does_not_recompute_every_historical_media=True)
            c.write_new(out/'RESULT.json',final)
            return final
    except BaseException as error:
        if child.exists():child.chmod(0o444)
        if not(out/'FAILURE.json').exists():c.write_new(out/'FAILURE.json',dict(schema='si34-diagnostic-provenance-ordinary-failure/1',
            error=str(error),error_type=type(error).__name__,model_segment_accepted=False,retained_outputs=True,
            original_inputs_written=False,automatic_retry=False))
        raise


def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--plan',type=Path,required=True)
    parser.add_argument('--execute-diagnostic-provenance-r2-model',action='store_true');args=parser.parse_args()
    if args.execute_diagnostic_provenance_r2_model:
        value=run(args.plan,True);print(json.dumps(dict(accepted=value['model_segment_accepted'],diagnostic_only=True)))
    else:
        c.validate_plan(args.plan);print(json.dumps(dict(plan=pin(args.plan),guest_executed=False)))


if __name__=='__main__':main()
