#!/usr/bin/env python3
"""Run ordinary input for the independent experimental live-VFS PRG.

The actual PRG may transition through its validated native handoff. No host
CPU/RAM/PC/flag injection or installer is supplied. Retained model COW media
changes are applied to the one task-owned child only after clean termination.
"""
import argparse
import gzip
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from si34_launcher_manifest import check, read_json, pinned, file_pin
from si34_lifecycle_stock import apply_delta
from live_model_profile import model_profile,cp15_coverage,STOCK_MODEL_SHA
from ordinary_documents import observe_exports
from readonly_get_resume import admit as admit_readonly_get_resume
from ordinary_container import PHASES as CONTAINER_PHASES, validate_plan as validate_container_plan, result_scope
from ordinary_promotion import validate_plan as validate_promotion_plan
from installed_launcher import validate_plan as validate_installed_plan, require_marker as require_installed_marker


def write_new(path, obj):
    with path.open('x') as stream:
        stream.write(json.dumps(obj, indent=2) + '\n')


def ordinary_argv_only(argv):
    """Reject every non-observational/non-ordinary input option by construction."""
    arity = {'--model':1,'--cm-identity-profile':1,'--snapshot-in':1,
        '--max-guest-us':1,'--max-instructions':1,'--max-wall-seconds':1,
        '--no-instruction-tail':0,'--stop-on-bad':0,'--stop-on-fault':0,
        '--trace-limit':1,'--io-trace-limit':1,'--usb-after-us':1,
        '--send-file':2,'--get-file':2,'--usb-list':1,'--stop-after-usb':0,
        '--summary':1,'--trace':1,'--frame':1,'--snapshot-out':1,
        '--frame-dir':1,'--frame-at-us':1,'--key-at-us':4,'--touch-at-us':5,
        '--watch-pc':1,'--watch-pc-limit':1,'--usb-protocol':1,'--stop-pc':1}
    repeat = {'--send-file','--get-file','--usb-list','--frame-at-us',
              '--key-at-us','--touch-at-us','--watch-pc'}
    seen=set();index=1
    while index<len(argv):
        flag=argv[index]
        check(flag in arity,'not an ordinary/observational option: '+flag)
        check(flag not in seen or flag in repeat,'duplicate option: '+flag)
        if flag=='--usb-protocol':
            check(index+1<len(argv)and argv[index+1]=='nnse','only the supported native NNSE host protocol')
        seen.add(flag);index+=arity[flag]+1
        check(index<=len(argv),'truncated ordinary option')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--plan', type=Path, required=True)
    args = parser.parse_args()
    plan = read_json(args.plan)
    check(plan['schema'] in ('si34-live-launcher-execution-plan/2','si34-ordinary-container-promotion-plan/1','si34-ordinary-container-promotion-recovery-plan/1') and
          plan['guest_executed'] is False and plan['physical_execution_allowed'] is False,
          'unreviewed plan scope')
    out = Path(plan['run_directory']).resolve(strict=True)
    require_installed_marker(read_json(pinned(plan['source_result'],1024*1024)),plan)
    is_upload = plan['phase']=='upload'
    container = validate_container_plan(plan) if plan['phase'] in CONTAINER_PHASES or 'container_staging' in plan else None
    promotion = validate_promotion_plan(plan) if plan['schema']in ('si34-ordinary-container-promotion-plan/1','si34-ordinary-container-promotion-recovery-plan/1') else None
    installed = validate_installed_plan(plan) if 'installed_launcher'in plan else None
    child = pinned(plan['expected_task_child'], 138412032)
    check(child.parent in (out, out.parent) and child.name == 'media.child.raw', 'not the owned child')
    check(shutil.disk_usage(out).free > 1200 * 1024 * 1024, 'disk resource window')
    before = {'plan': file_pin(args.plan), **plan['inputs']}
    for name, spec in before.items():
        pinned(spec, 32 * 1024 * 1024)
    for key in ('source_result', 'source_plan', 'build', 'payload_receipt'):
        if key in plan:
            before[key] = file_pin(pinned(plan[key], 1024 * 1024))
    if 'document_export_helper'in plan:
        before['document_export_helper']=file_pin(pinned(plan['document_export_helper'],1024*1024))
        check(before['document_export_helper']==file_pin(Path(__file__).with_name('ordinary_documents.py')),
            'native document export helper identity differs')
    recovery=plan.get('failed_readonly_GET_parent')
    if recovery:
        actual=admit_readonly_get_resume(Path(recovery['failed_parent']['path']))
        check(actual==recovery,'failed read-only GET recovery binding differs')
        before['readonly_get_resume_validator']=recovery['validator']
    relocation=plan.get('NAND_relocation')
    if relocation:
        source=pinned(relocation['source'],138412032)
        check(relocation['target']==plan['expected_task_child'] and
            relocation['snapshot_unchanged']==before['snapshot'] and
            all(relocation['source'][k]==relocation['target'][k] for k in ('bytes','sha256')) and
            (source.stat().st_dev,source.stat().st_ino)!=(child.stat().st_dev,child.stat().st_ino),
            'relocation does not retain the exact accepted paired bytes')
        before['relocation_source']=relocation['source']
    profile=plan.get('model_transition')
    if profile:
        actual=model_profile(before['model_build'],before['encoding_tests'],before['model_source_comparison'],before['prior_model'])
        check(actual==profile and actual['to_model']==before['model'] and
            actual['validator']==before['model_profile_validator'],'explicit audit model binding differs')
    else:
        check(before['model']['sha256']==STOCK_MODEL_SHA,'unreviewed model replacement')
    argv = plan['argv']
    ordinary_argv_only(argv)
    observation_stop=plan['UI'].get('stop_before_pc')
    check(('--stop-pc'in argv)==(observation_stop is not None),'observation-stop declaration differs')
    if observation_stop is not None:
        check(type(observation_stop)is int and 0x10000000<=observation_stop<0x12000000 and observation_stop%4==0 and
            argv[argv.index('--stop-pc')+1]==hex(observation_stop) and not is_upload and
            plan['expected_USB_actions']==0,'invalid native observation stop')
    if plan.get('paired_payload_uploaded'):
        check(is_upload and plan['expected_USB_actions']==4 and
            plan['readbacks']=={'payload':'readback-payload.pncz.tns','candidate':'readback-v2.tns'},
            'paired upload requires both exact readbacks')
        transfers=[]
        for index,flag in enumerate(argv):
            if flag in ('--send-file','--get-file'):
                transfers.append(argv[index:index+3])
        check(transfers==[
            ['--send-file',before['payload']['path'],'/payload.pncz.tns'],
            ['--get-file','/payload.pncz.tns',str(out/'readback-payload.pncz.tns')],
            ['--send-file',before['candidate']['path'],'/si34-live-v2.tns'],
            ['--get-file','/si34-live-v2.tns',str(out/'readback-v2.tns')]],
            'paired upload differs from the two build-pinned files')
    check(argv[0] == before['model']['path'] and '--snapshot-in' in argv and
          argv[argv.index('--snapshot-in')+1] == before['snapshot']['path'], 'snapshot binding')
    check(not any(x in argv for x in ('--entry', '--payload', '--raw', '--flash', '--boot1',
                                     '--pc', '--register', '--memory-write')), 'unexpected intervention')
    expected_env = dict(PN_HISTORY_SPARSE_FLAGS='1', PN_NAND_READONLY='1',
        PN_AUDIT_SNAPSHOT_FLASH=str(child), PN_AUDIT_SNAPSHOT_BOOT1=before['boot1']['path'],
        PN_NAND_AUDIT=str(out/'nand.jsonl'), PN_NAND_AUDIT_MAX_SITES='65536',
        PN_NAND_DELTA=str(out/'media.delta'), LD_PRELOAD=before['fixed_time']['path'])
    check(plan['environment'] == expected_env, 'unexpected environment')
    snapshot_output = Path(argv[argv.index('--snapshot-out')+1])
    check(snapshot_output.parent == out, 'snapshot output directory')
    for name in ('model.log', 'summary.json', snapshot_output.name, 'RESULT.json', 'EXECUTION.json'):
        check(not (out/name).exists(), 'output exists: '+name)
    document_exports=plan.get('document_exports',[])
    for export in document_exports:
        check(Path(export['file']).name==export['file'] and not(out/export['file']).exists(),
            'native document output path exists or escapes run')
    invocation = dict(schema='si34-live-launcher-model-invocation/2', plan=before['plan'],
        inputs=before, child_before=plan['expected_task_child'], argv=argv,
        environment=expected_env, runner=file_pin(Path(__file__)),
        NAND_relocation=relocation,
        model_transition=profile,
        failed_readonly_GET_parent=recovery,
        installation_or_guest_state_injection=False)
    if container:invocation['container_staging']=container
    if installed:invocation['installed_launcher']=installed
    if promotion:
        invocation['schema']='si34-ordinary-container-promotion-recovery-invocation/1'if 'recovery_anchor'in promotion else 'si34-ordinary-container-promotion-invocation/1'
        invocation['ordinary_promotion']=promotion
    write_new(out/'EXECUTION.json', invocation)
    env = {k:v for k,v in os.environ.items() if not k.startswith(('PN_', 'PNR_')) and k != 'LD_PRELOAD'}
    env.update(expected_env)
    started = time.monotonic(); peak = 0; forced = None
    with (out/'model.log').open('xb') as log:
        proc = subprocess.Popen(argv, env=env, stdout=log, stderr=subprocess.STDOUT)
        while proc.poll() is None:
            try:
                lines = Path(f'/proc/{proc.pid}/status').read_text().splitlines()
                peak = max(peak, next((int(x.split()[1]) for x in lines if x.startswith('VmRSS:')), 0))
            except FileNotFoundError:
                pass
            if peak > 768 * 1024:
                forced = 'RSS bound exceeded'
            if time.monotonic()-started > 360:
                forced = 'external wall bound exceeded'
            if shutil.disk_usage(out).free < 1050 * 1024 * 1024:
                forced = 'remaining disk bound exceeded'
            if forced:
                proc.terminate()
                try: proc.wait(timeout=3)
                except subprocess.TimeoutExpired: proc.kill(); proc.wait()
                break
            time.sleep(.1)
        rc = proc.wait()
    elapsed = time.monotonic()-started
    summary = read_json(out/'summary.json') if (out/'summary.json').exists() else None
    source_unchanged = all(file_pin(spec['path']) == spec for spec in before.values())
    child_unchanged = file_pin(child) == plan['expected_task_child']
    events = [json.loads(line) for line in (out/'nand.jsonl').read_text().splitlines()] if (out/'nand.jsonl').exists() else []
    covered = any(x['kind']=='audit-coverage' and x.get('complete') for x in events)
    cp15=cp15_coverage(events) if profile else None
    if profile:covered=covered and cp15['passed']
    intents = [x for x in events if x['kind']=='mutation-intent']
    commits = [x for x in events if x['kind']=='mutation-committed']
    pending = None; ordered = True
    for event in events:
        if event['kind']=='mutation-intent':
            ordered &= pending is None
            pending = event
        elif event['kind']=='mutation-committed':
            ordered &= pending is not None and event['row']==pending['row']
            pending = None
    ordered &= pending is None and len(intents)==len(commits)
    expected_stop = 'stop-pc' if observation_stop is not None else ('usb-actions-complete' if '--stop-after-usb' in argv else 'guest-time-limit')
    clean = bool(not rc and not forced and summary and summary['stop_reason']==expected_stop and
        (observation_stop is None or summary['pc']==observation_stop) and
        not summary['unsupported_accesses'] and
        all(summary['fault_state'][k]==0 for k in ('address','data_status','instruction_status')))
    actions = summary['usb_actions'] if summary else []
    expected_actions = plan['expected_USB_actions']
    usb_complete = bool(len(actions)==expected_actions and all(x['finished'] and x['progress']==100 for x in actions))
    readbacks = {}
    requested_readbacks = plan['readbacks']
    for name, filename in requested_readbacks.items():
        p = out/filename
        actual = file_pin(p) if p.exists() else None
        readbacks[name] = dict(actual=actual, expected=before[name], exact=bool(actual and
            all(actual[k]==before[name][k] for k in ('bytes','sha256'))))
    materialized = None
    if clean and source_unchanged and child_unchanged and covered and ordered:
        check(sum(x['kind']=='delta-export-complete' for x in events)==1, 'delta export missing')
        child.chmod(0o600)
        materialized = apply_delta(child, out/'media.delta')
        child.chmod(0o444)
    documents=observe_exports(document_exports,out,actions,before)
    accepted = bool(materialized and usb_complete and all(x['exact'] for x in readbacks.values()) and
        all(x['accepted']for x in documents))
    result = dict(schema='si34-live-launcher-model-result/2', invocation=file_pin(out/'EXECUTION.json'),
        plan=before['plan'], returncode=rc, forced_stop=forced, elapsed_seconds=elapsed, peak_RSS_KiB=peak,
        summary=summary, source_inputs_unchanged=source_unchanged, child_unchanged_during_guest=child_unchanged,
        clean_model_segment=clean, NAND_audit_complete=covered, NAND_mutation_intents=len(intents),
        explicit_model_transition=profile,CP15_audit_coverage=cp15,
        failed_readonly_GET_parent=recovery,
        unknown_coprocessor_warnings=[x for x in (out/'model.log').read_text(errors='replace').splitlines()
            if 'Unknown coprocessor instruction' in x],
        NAND_commits=len(commits), NAND_intent_commit_order_valid=ordered, materialized_media=materialized,
        USB_all_actions_complete=usb_complete, readbacks=readbacks, upload_and_GET_accepted=bool(is_upload and accepted),
        native_document_exports=documents,
        model_segment_accepted=accepted, UI_visual_outcome='requires independent frame inspection',
        native_observation_stop_before_pc=observation_stop,guest_registers_or_PC_changed=False,
        paired_state=dict(snapshot=file_pin(snapshot_output), NAND=file_pin(child)) if materialized else None,
        ordinary_PRG_dispatch_observed=False, PNSC_preflight_completed=False,
        experimental_live_transition_possible=container is None and promotion is None,whole_handoff_outcome='requires actual stage/trace/frame verification',
        stock_handoff_qualified=False, physical_hardware=False)
    if container:
        result['container_staging']=result_scope(plan['phase'],container,accepted)
    if installed:result['installed_launcher']=installed
    if promotion:
        result['schema']='si34-ordinary-container-promotion-recovery-result/1'if 'recovery_anchor'in promotion else 'si34-ordinary-container-promotion-result/1'
        result['ordinary_promotion']=dict(promotion,model_segment_completed=accepted,
            native_promotion_verified=False,canonical_container_verified=False)
    write_new(out/'RESULT.json', result)
    for name in ('trace.jsonl', 'nand.jsonl'):
        p = out/name
        if p.exists():
            target = out/(name+'.gz')
            with p.open('rb') as src, target.open('xb') as raw:
                with gzip.GzipFile(fileobj=raw, mode='wb', compresslevel=6, mtime=0) as dst:
                    shutil.copyfileobj(src, dst, 65536)
            p.unlink()
    print(json.dumps(dict(result=file_pin(out/'RESULT.json'), accepted=accepted,
        clean_model_segment=clean, elapsed_seconds=elapsed, peak_RSS_KiB=peak,
        USB_all_actions_complete=usb_complete, paired_state=result['paired_state'])))


if __name__ == '__main__':
    main()
