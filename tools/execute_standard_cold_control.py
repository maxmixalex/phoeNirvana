#!/usr/bin/env python3
"""Independent CM r6 cold-control tools. No execution without `run --execute`.

First-prefill/log interruption remains disabled. Preparation writes only small
JSON. Run creates one independent COW child; never resumes a source6.4 snapshot
for cold Boot1. Ordinary UI resumes only the newly verified cold lane.
"""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import time

from standard_cold_installation import check, pin, checked, read, installation, ordinary_source
import standard_cold_control as c
from standard_cold_evidence import delta_identity, delta_records


def publish_delta(child, path, expected):
    check(pin(child)['sha256'] == expected['source_sha256'] and child.stat().st_nlink == 1,
          'child changed or aliased before materialization')
    child.chmod(0o600)
    try:
        with child.open('r+b') as output, path.open('rb') as changes:
            for index,data in delta_records(changes):
                output.seek(index*135168); output.write(data)
            output.flush(); os.fsync(output.fileno())
    finally:
        child.chmod(0o444)
    check(pin(child)['sha256'] == expected['final_sha256'], 'materialized child differs')


def stop_process(proc):
    """Reap a live child on every exit, including host errors and interrupts."""
    if proc is not None and proc.poll() is None:
        try:
            proc.terminate()
        except ProcessLookupError:
            pass
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            try:
                proc.kill()
            except ProcessLookupError:
                pass
            proc.wait()


def monitored_process(argv, env, out, budgets, started):
    proc=None; peak=0; forced=None
    with (out/'model.log').open('xb') as log:
        try:
            proc=subprocess.Popen(argv,env=env,stdout=log,stderr=subprocess.STDOUT)
            while proc.poll() is None:
                try:
                    lines=Path(f'/proc/{proc.pid}/status').read_text().splitlines()
                    peak=max(peak,next((int(x.split()[1]) for x in lines if x.startswith('VmRSS:')),0))
                except FileNotFoundError:
                    pass
                if peak > budgets['RSS_MiB']*1024:forced='RSS bound'
                if time.monotonic()-started > budgets['external_wall_seconds']:forced='wall bound'
                if shutil.disk_usage(out).free < budgets['minimum_free_MiB']*(1 << 20):forced='remaining disk bound'
                for name,limit in c.OUTPUT_LIMITS.items():
                    if (out/name).exists() and (out/name).stat().st_size > limit:forced='output size bound: '+name
                if forced:
                    stop_process(proc)
                    break
                time.sleep(.1)
            return proc.wait(),peak,forced
        finally:
            # Keep the log descriptor open until the process has stopped. This
            # also handles KeyboardInterrupt/SystemExit, not just Exception.
            stop_process(proc)


def run(plan_path, review_path, execute=False):
    check(execute is True, 'model execution requires explicit run --execute')
    plan_ref=pin(plan_path,2 << 20); plan=read(plan_path)
    cold=plan['schema'] == c.PLAN_SCHEMA
    if cold:
        c.cold_shape(plan); c.source_again(plan['source']); parent=None
        review=read(review_path)
        check(review == dict(schema='si34-standard-cold-execution-review/1',plan=plan_ref,reviewer='root',
            direct_plan_review=True,purpose='ordinary-committed-control',log_interruption=False,
            physical_execution_allowed=False), 'exact cold plan review required')
        source=plan['source']['source_media']
    else:
        check(review_path is None,'UI review is already pinned in its plan')
        _,parent=c.validate_ui_plan(plan); source=plan['parent_pair']['NAND']
    original=checked(source); out=Path(plan['run_directory']); child=out/'media.child.raw'
    check(out.is_absolute() and out == out.resolve() and not out.exists() and
          not any(p.is_symlink() for p in (out,*out.parents)), 'fresh canonical run directory required')
    check(out.parent.is_dir() and shutil.disk_usage(out.parent).free >= plan['budgets']['initial_free_MiB']*(1 << 20),
          '2200 MiB initial storage gate')
    before=[plan_ref,*plan['source_pins'],*plan['inputs'].values(),source]
    if cold:before.append(pin(review_path,1 << 20))
    else:before.extend((plan['anchor'],plan['review'],plan['parent_result']))
    for ref in before:checked(ref)
    out.mkdir()
    try:
        with original.open('rb') as src, child.open('xb') as dst:
            shutil.copyfileobj(src,dst,65536); dst.flush(); os.fsync(dst.fileno())
        child.chmod(0o444)
        check(pin(child) == plan['expected_child'] and pin(original) == source and
              (original.stat().st_dev,original.stat().st_ino) != (child.stat().st_dev,child.stat().st_ino) and
              child.stat().st_nlink == 1, 'independent exact child required')
        c.write_new(out/'EXECUTION.json',dict(schema='si34-standard-cold-invocation/1',plan=plan_ref,
            argv=plan['argv'],environment=plan['environment'],inputs=plan['inputs'],
            source_pins=plan['source_pins'],child_before=plan['expected_child'],runner=pin(__file__,1 << 20)))
        check(pin(plan_path,2 << 20) == plan_ref and plan['source_pins'] == c.sources(), 'last pre-run source check')
        env={k:v for k,v in os.environ.items() if not k.startswith(('PN_','PNR_')) and k != 'LD_PRELOAD'}
        env.update(plan['environment'])
        started=time.monotonic()
        rc,peak,forced=monitored_process(plan['argv'],env,out,plan['budgets'],started)
        summary=read(out/'summary.json') if (out/'summary.json').exists() else None
        stable=all(pin(ref['path']) == ref for ref in before)
        # Re-run frozen installation/model/input evidence after model exit.
        # A JSON boolean from an earlier validation is not source stability.
        if stable:
            try:
                if cold:c.source_again(plan['source'])
                else:c.validate_ui_plan(plan)
            except (ValueError,OSError,KeyError,TypeError):stable=False
        child_unchanged=pin(child) == plan['expected_child']
        initial=dict(schema=c.RESULT_SCHEMA if cold else c.UI_RESULT_SCHEMA,plan=plan_ref,
            invocation=pin(out/'EXECUTION.json',2 << 20),returncode=rc,forced_stop=forced,summary=summary,
            source_inputs_unchanged=stable,child_unchanged_during_guest=child_unchanged,
            elapsed_seconds=time.monotonic()-started,peak_RSS_KiB=peak,paired_state=None,
            model_segment_accepted=False,log_interruption=False,first_format_cut_qualified=False,
            physical_hardware=False,whole_system_acceptance=False)
        c.write_new(out/'PROCESS-RESULT.json',initial)
        check(rc == 0 and forced is None and stable and child_unchanged,'unclean process: retained without materialization')
        c.summary_clean(summary,plan['budgets']['guest_us'],cold,plan.get('UI'))
        # Verify complete audit and derive expected final hash before applying
        # any exported block to the single task-owned child.
        from standard_cold_evidence import audit_rows,read_rows,initial_dirty_blocks
        import importlib
        delta=delta_identity(original,out/'media.delta')
        check(delta['source_sha256'] == source['sha256'],'delta source changed')
        audit_rows(read_rows(out/'nand.jsonl'),delta,importlib.import_module('live_model_profile').cp15_coverage,cold,
            () if cold else initial_dirty_blocks(plan['inputs']['snapshot']['path']))
        publish_delta(child,out/'media.delta',delta)
        observed=dict(initial,paired_state=dict(snapshot=pin(out/'final.snp',32 << 20),NAND=pin(child)))
        c.write_new(out/'OBSERVED-PAIR.json',observed)
        proof=c.episode(plan_path,out/'OBSERVED-PAIR.json',None if cold else parent['summary'])
        final=dict(observed,model_segment_accepted=True,independent_storage_checks=c.storage_proof(proof),
            original_inputs_still_unchanged=all(pin(r['path'])==r for r in before),
            Home_or_application_outcome='requires independent native inventory and actual frame review')
        check(final['original_inputs_still_unchanged'],'source changed during final verification')
        c.write_new(out/'RESULT.json',final)
        return final
    except BaseException as error:
        if not (out/'FAILURE.json').exists():
            c.write_new(out/'FAILURE.json',dict(schema='si34-standard-cold-failure/1',error=str(error),error_type=type(error).__name__,
                model_segment_accepted=False,retained_outputs=True,original_inputs_written=False))
        raise


def main():
    p=argparse.ArgumentParser(description=__doc__); sub=p.add_subparsers(dest='command',required=True)
    bind=sub.add_parser('installation'); bind.add_argument('--session',type=Path,required=True)
    src=sub.add_parser('source'); src.add_argument('--session',type=Path,required=True)
    src.add_argument('--parent',type=Path,required=True);src.add_argument('--inventory',type=Path,required=True)
    src.add_argument('--purpose',default='ordinary-committed-control')
    plan=sub.add_parser('prepare-cold');plan.add_argument('--source',type=Path,required=True);plan.add_argument('--run-directory',type=Path,required=True)
    anchor=sub.add_parser('accept-Home')
    for key in ('plan','result','inventory','review'):anchor.add_argument('--'+key,type=Path,required=True)
    ui=sub.add_parser('prepare-ui')
    for key in ('anchor','parent','review','run-directory'):ui.add_argument('--'+key,type=Path,required=True)
    for parser in (bind,src,plan,anchor,ui):parser.add_argument('--output',type=Path,required=True)
    execute=sub.add_parser('run');execute.add_argument('--plan',type=Path,required=True)
    execute.add_argument('--review',type=Path);execute.add_argument('--execute',action='store_true')
    a=p.parse_args()
    if a.command == 'run':
        value=run(a.plan,a.review,a.execute); print(json.dumps(dict(accepted=value['model_segment_accepted'])));return
    if a.command == 'installation':value=installation(a.session)[0]
    elif a.command == 'source':value=ordinary_source(a.session,a.parent,a.inventory,a.purpose)[0]
    elif a.command == 'prepare-cold':value=c.prepare_cold(read(a.source),a.run_directory)
    elif a.command == 'accept-Home':value=c.home_anchor(a.plan,a.result,a.inventory,a.review)
    else:value=c.prepare_ui(a.anchor,a.parent,a.review,a.run_directory)
    c.write_new(a.output,value)
    print(json.dumps(dict(output=pin(a.output,2 << 20),guest_executed=False)))


if __name__ == '__main__':main()
