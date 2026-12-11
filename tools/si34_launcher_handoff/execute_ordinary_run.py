#!/usr/bin/env python3
"""Execute a pinned ordinary stock upload/GET plan on its one owned NAND.

No installation, CPU/RAM injection, flags override, private file service, or
runtime transition occurs. Guest writes use the unchanged model's COW NAND;
only a completed exported delta is applied after the process has terminated.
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
        '--watch-pc':1,'--watch-pc-limit':1}
    repeat = {'--send-file','--get-file','--usb-list','--frame-at-us',
              '--key-at-us','--touch-at-us','--watch-pc'}
    seen=set();index=1
    while index<len(argv):
        flag=argv[index]
        check(flag in arity,'not an ordinary/observational option: '+flag)
        check(flag not in seen or flag in repeat,'duplicate option: '+flag)
        seen.add(flag);index+=arity[flag]+1
        check(index<=len(argv),'truncated ordinary option')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--plan', type=Path, required=True)
    args = parser.parse_args()
    plan = read_json(args.plan)
    check(plan['schema'] in ('si34-ordinary-preflight-execution-plan/1','si34-ordinary-stock-UI-plan/1') and
          plan['guest_executed'] is False and plan['physical_execution_allowed'] is False,
          'unreviewed plan scope')
    out = Path(plan['run_directory']).resolve(strict=True)
    is_upload = plan['schema'] == 'si34-ordinary-preflight-execution-plan/1'
    child = pinned(plan['expected_task_child'], 138412032)
    check(child.parent in (out, out.parent) and child.name == 'media.child.raw', 'not the owned child')
    check(shutil.disk_usage(out).free > 1200 * 1024 * 1024, 'disk resource window')
    before = {'plan': file_pin(args.plan), **plan['inputs']}
    for name, spec in before.items():
        pinned(spec, 32 * 1024 * 1024)
    for key in ('source_result', 'source_plan', 'build', 'payload_receipt'):
        if key in plan:
            before[key] = file_pin(pinned(plan[key], 1024 * 1024))
    relocation=plan.get('NAND_relocation')
    if relocation:
        source=pinned(relocation['source'],138412032)
        check(relocation['target']==plan['expected_task_child'] and
            relocation['snapshot_unchanged']==before['snapshot'] and
            all(relocation['source'][k]==relocation['target'][k] for k in ('bytes','sha256')) and
            (source.stat().st_dev,source.stat().st_ino)!=(child.stat().st_dev,child.stat().st_ino),
            'relocation does not retain the exact accepted paired bytes')
        before['relocation_source']=relocation['source']
    check(before['model']['sha256'] == 'c864383b6931e8dd4d10c6e1c62681fdfc4d1086f433ea68c03f895b99259787',
          'model is not the preserved stock reset model')
    argv = plan['argv']
    ordinary_argv_only(argv)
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
    invocation = dict(schema='si34-ordinary-stock-model-invocation/1', plan=before['plan'],
        inputs=before, child_before=plan['expected_task_child'], argv=argv,
        environment=expected_env, runner=file_pin(Path(__file__)),
        NAND_relocation=relocation,
        installation_or_guest_state_injection=False)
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
            if time.monotonic()-started > 240:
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
    expected_stop = 'usb-actions-complete' if '--stop-after-usb' in argv else 'guest-time-limit'
    clean = bool(not rc and not forced and summary and summary['stop_reason']==expected_stop and
        not summary['unsupported_accesses'] and
        all(summary['fault_state'][k]==0 for k in ('address','data_status','instruction_status')))
    actions = summary['usb_actions'] if summary else []
    expected_actions = 5 if is_upload else len(plan.get('readbacks',{}))
    usb_complete = bool(len(actions)==expected_actions and all(x['finished'] and x['progress']==100 for x in actions))
    readbacks = {}
    requested_readbacks = {'candidate':'readback-preflight.tns','payload':'readback-payload.pncz.tns'} if is_upload else plan.get('readbacks',{})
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
    accepted = bool(materialized and usb_complete and all(x['exact'] for x in readbacks.values()))
    result = dict(schema='si34-ordinary-stock-model-result/1', invocation=file_pin(out/'EXECUTION.json'),
        plan=before['plan'], returncode=rc, forced_stop=forced, elapsed_seconds=elapsed, peak_RSS_KiB=peak,
        summary=summary, source_inputs_unchanged=source_unchanged, child_unchanged_during_guest=child_unchanged,
        clean_model_segment=clean, NAND_audit_complete=covered, NAND_mutation_intents=len(intents),
        NAND_commits=len(commits), NAND_intent_commit_order_valid=ordered, materialized_media=materialized,
        USB_all_actions_complete=usb_complete, readbacks=readbacks, upload_and_GET_accepted=bool(is_upload and accepted),
        model_segment_accepted=accepted, UI_visual_outcome='requires independent frame inspection',
        paired_state=dict(snapshot=file_pin(snapshot_output), NAND=file_pin(child)) if materialized else None,
        ordinary_PRG_dispatch_observed=False, PNSC_preflight_completed=False,
        stock_handoff_qualified=False, physical_hardware=False)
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
