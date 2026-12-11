#!/usr/bin/env python3
"""Prepare or execute one bounded normal VBUS fall from the passive baseline parent.

Preparation is read-only apart from a new plan. Execution requires an explicit
flag and a separately coordinated model window. It uses only the new external
OTG input, ordinary snapshot continuation and the original observation hooks.
"""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time

from audit_si34_power_paths import CM24, code, states, u32
from compare_si34_usb_cable_baseline import MIN_FREE, write
from si34_native_return_observe import native_locale
from si34_usb_cable_profile import pin
from validate_si34_usb_cable_model import check, exact, validate
from si34_lifecycle_stock import apply_delta
sys.path.insert(0, str(Path(__file__).resolve().parent / 'si34_launcher_handoff'))
from live_model_profile import cp15_coverage

REVIEW_SHA = 'b1002ab197b94e41502e75ca969d8f343404b7498298f0fb68cda3123c868781'
CONTRACT_SHA = 'ddfbe1d8054827c9c6d5193a8e2f64ae0cbdaa685f3d8bd8c8ab353d0b98a072'
EXTRA_WATCHES = [0x10105280, 0x104895e8, 0x1048960c, 0x10a0ddd0, 0x10001f5c]


def power_observation(snapshot, summary, raw):
    mem, locale = native_locale(dict(paired_state=dict(snapshot=snapshot), summary=summary), raw)
    context = u32(raw, 0x10105454)
    check(context == 0x113f7090, 'provider selector context source differs')
    flags = [mem.u32(context + 0x4c + 4 * i) for i in range(6)]
    mode_map = list(raw[0xb23288:0xb2328e])
    check(mode_map == [0, 1, 1, 2, 2, 3], 'provider selector table differs')
    override = mem.u8(context)
    selected = next((i for i, value in enumerate(flags) if value), None)
    mode = (mode_map[selected] if selected is not None else 4) if override == 0 else None
    # The provider selector and state-machine configuration are distinct
    # native objects; 10105454 binds the former, 10105ae0 the latter.
    state_context = u32(raw, 0x10105ae0)
    check(state_context == 0x1130eb38, 'state-machine context source differs')
    state = mem.u32(state_context + 0x98)
    names = states(raw)
    check(state < len(names), 'unrecognized native power state')
    return dict(locale=locale, provider_flags=flags,
        provider_order=['CTB', 'USB', 'Charger', 'Cradle', 'Module', 'PTT'],
        provider_context=context, state_machine_context=state_context,
        provider_flags_physical=mem.pa(context + 0x4c),
        power_state=state, power_state_name=names[state]['name'], mode_override=override,
        next_off_inference=dict(inference_only=True, selected_provider=selected, mode=mode,
            actually_requested=False), kernel_tick=mem.u32(0x11486a34),
        deadline=mem.u32(0x11486a4c), PWR_TO=dict(enabled=mem.u8(0x113f70b8),
            initial_ticks=mem.u32(0x113f70c0), reschedule_ticks=mem.u32(0x113f70c4)),
        native_setter=code(raw, {'provider_flag_setter': (0x10105280, 0x1010530c)}, mem),
        USB_callback=mem.u32(0x11415aac), physical_time_qualified=False)


def make_plan(parent_path, build_path, tests_path, review_path, contract_path, raw_path, out):
    transition = validate(build_path, tests_path)
    review_pin, contract_pin, raw_pin = pin(review_path), pin(contract_path), pin(raw_path)
    check(review_pin['sha256'] == REVIEW_SHA and contract_pin['sha256'] == CONTRACT_SHA and
          raw_pin['sha256'] == CM24, 'fixed passive review/native contract/raw identity differs')
    review = json.loads(review_path.read_text()); contract = json.loads(contract_path.read_text())
    check(review['passed'] and review['additional_guest_runs'] == 0 and
          review['snapshot']['differing_bytes'] == 0 and not review['cable_event_qualified'],
          'passive qualification differs')
    exact(review['previous_failed_comparison'])
    first_path = Path(review['previous_failed_comparison']['path'])
    first = json.loads(first_path.read_text()); exact(first['plan'])
    baseline = json.loads(Path(first['plan']['path']).read_text())
    check(baseline['model_transition']['to_model'] == transition['to_model'],
          'passive baseline did not exercise this model')
    parent_path = parent_path.resolve(strict=True)
    parent = json.loads(parent_path.read_text())
    parent_plan_path = parent_path.parent / 'PLAN.json'
    parent_plan = json.loads(parent_plan_path.read_text())
    check(parent['model_segment_accepted'] and parent['source_inputs_unchanged'] and
          not parent['guest_registers_or_PC_changed'] and not parent['physical_hardware'],
          'ordinary parent scope differs')
    inputs = dict(parent_result=pin(parent_path), parent_plan=pin(parent_plan_path),
        snapshot=parent['paired_state']['snapshot'], NAND=parent['paired_state']['NAND'],
        **{k:parent_plan['inputs'][k] for k in ('boot1', 'fixed_time', 'candidate', 'payload')})
    check(inputs == baseline['inputs'], 'cable experiment must use the exact passive baseline parent')
    check(contract['result'] == inputs['parent_result'] and contract['snapshot'] == inputs['snapshot'],
          'native contract binds a different parent')
    check(all(e['applied'] for e in parent['summary']['timed_key_events']), 'pending parent key transition')
    for row in inputs.values(): exact(row)
    host = parent['summary']['usb_host']
    check(not host['connected'] and not host['sending'] and host['state'] == host['pending_actions'] == 0 and
          not parent['summary']['usb_host_packet_queue'], 'parent USB host transport is not quiescent')
    before = power_observation(inputs['snapshot'], parent['summary'], raw_path.read_bytes())
    check(before['provider_flags'] == [0, 0, 1, 0, 0, 0] and before['mode_override'] == 0 and
          before['USB_callback'] == 0x10322124, 'inspected parent power context differs')
    watches = list(dict.fromkeys(contract['guest_watch_plan'] + EXTRA_WATCHES))
    output = out.resolve(); child = output / 'media.child.raw'
    argv = [transition['to_model']['path'], '--model', 'cm-cas', '--cm-identity-profile',
        'observed-cm-cas-20261205', '--snapshot-in', inputs['snapshot']['path'],
        '--max-guest-us', '6000000', '--max-instructions', '1000000000', '--max-wall-seconds', '90',
        '--no-instruction-tail', '--stop-on-bad', '--stop-on-fault', '--trace-limit', '0',
        '--io-trace-limit', '20000', '--watch-pc-limit', '64', '--usb-vbus-at-us', '500000', '0',
        '--trace', str(output / 'trace.jsonl'), '--summary', str(output / 'summary.json'),
        '--frame', str(output / 'final.ppm'), '--frame-dir', str(output),
        '--frame-at-us', '1000000', '--frame-at-us', '5000000',
        '--snapshot-out', str(output / 'final.snp')]
    for pc in watches: argv += ['--watch-pc', hex(pc)]
    argv += ['--watch-read', hex(before['provider_flags_physical']), '24']
    environment = dict(PN_HISTORY_SPARSE_FLAGS='1', PN_NAND_READONLY='1',
        PN_AUDIT_SNAPSHOT_FLASH=str(child), PN_AUDIT_SNAPSHOT_BOOT1=inputs['boot1']['path'],
        PN_NAND_AUDIT=str(output / 'nand.jsonl'), PN_NAND_AUDIT_MAX_SITES='65536',
        PN_NAND_DELTA=str(output / 'media.delta'), LD_PRELOAD=inputs['fixed_time']['path'])
    return dict(schema='si34-vbus-fall-ordinary-plan/1', output=str(output), inputs=inputs,
        model_transition=transition, passive_review=review_pin, native_contract=contract_pin,
        raw=raw_pin, runner=pin(__file__), argv=argv, environment=environment,
        minimum_copy_free_bytes=MIN_FREE, maximum_RSS_KiB=768*1024,
        maximum_external_wall_seconds=120, minimum_running_free_bytes=1050*1024*1024,
        before_power=before, PC_watches=watches, watch_limit_per_PC=64,
        normal_external_inputs=[dict(type='VBUS', at_us=500000, present=False)],
        guest_seconds=6, normal_key_inputs=[], USB_transport_actions=[], host_Reset=False,
        guest_registers_PC_or_RAM_injection=False, physical_hardware=False,
        execution_requires_coordinated_window=True, guest_executed=False)


def execute(plan, plan_path):
    out = Path(plan['output'])
    check(set(out.iterdir()) == {plan_path}, 'run output must contain only its frozen plan')
    check(shutil.disk_usage(out).free >= plan['minimum_copy_free_bytes'],
          '1400 MiB gate before independent media copy')
    protected = [*plan['inputs'].values(), plan['raw'], plan['passive_review'], plan['native_contract'],
        plan['runner'], plan['model_transition']['to_model'], pin(plan_path)]
    for row in protected: exact(row)
    source = Path(plan['inputs']['NAND']['path']); child = out / 'media.child.raw'
    with source.open('rb') as src, child.open('xb') as dst: shutil.copyfileobj(src, dst, 65536)
    child.chmod(0o444); preimage = pin(child)
    check((preimage['bytes'], preimage['sha256']) ==
          (plan['inputs']['NAND']['bytes'], plan['inputs']['NAND']['sha256']), 'child copy mismatch')
    a, b = source.stat(), child.stat()
    check((a.st_dev, a.st_ino) != (b.st_dev, b.st_ino), 'media inode alias')
    environment = {k:v for k,v in os.environ.items() if not k.startswith(('PN_', 'PNR_')) and k != 'LD_PRELOAD'}
    environment.update(plan['environment']); start = time.monotonic(); peak = 0; forced = None
    with (out / 'model.log').open('xb') as log:
        proc = subprocess.Popen(plan['argv'], env=environment, stdout=log, stderr=subprocess.STDOUT)
        while proc.poll() is None:
            try:
                rows = Path(f'/proc/{proc.pid}/status').read_text().splitlines()
                peak = max(peak, next((int(x.split()[1]) for x in rows if x.startswith('VmRSS:')), 0))
            except FileNotFoundError: pass
            if peak > plan['maximum_RSS_KiB']: forced = 'RSS bound'
            if time.monotonic()-start > plan['maximum_external_wall_seconds']: forced = 'external wall bound'
            if shutil.disk_usage(out).free < plan['minimum_running_free_bytes']: forced = 'remaining disk bound'
            if forced:
                proc.terminate()
                try: proc.wait(timeout=3)
                except subprocess.TimeoutExpired: proc.kill(); proc.wait()
                break
            time.sleep(.1)
        rc = proc.wait()
    summary = json.loads((out / 'summary.json').read_text()) if (out / 'summary.json').exists() else None
    trace = [json.loads(x) for x in (out / 'trace.jsonl').read_text().splitlines()] if (out / 'trace.jsonl').exists() else []
    audit = [json.loads(x) for x in (out / 'nand.jsonl').read_text().splitlines()] if (out / 'nand.jsonl').exists() else []
    coverage = cp15_coverage(audit); pending = None; ordered = True; intents = commits = 0
    for e in audit:
        if e['kind'] == 'mutation-intent': ordered &= pending is None; pending = e; intents += 1
        elif e['kind'] == 'mutation-committed':
            ordered &= pending is not None and pending['row'] == e['row']; pending = None; commits += 1
    ordered &= pending is None and intents == commits
    unchanged = all(pin(x['path']) == x for x in protected); child_unchanged = pin(child) == preimage
    events = [x for x in trace if x.get('kind') == 'usb-vbus-input']
    event_ok = bool(summary and events == summary['usb_vbus_events'] and len(events) == 1 and
        summary['usb_vbus_events_complete'] and events[0]['attempted'] and events[0]['status'] == 0 and
        events[0]['requested_ns'] == 500000000 and 500000000 <= events[0]['applied_ns'] < 510000001 and
        events[0]['present'] is False and events[0]['missing_gates'] == 0 and
        events[0]['otg_before'] & 0x1f00 == 0xf00 and events[0]['otg_after'] & 0x1f00 == 0x1100)
    clean = bool(rc == 0 and not forced and summary and summary['stop_reason'] == 'guest-time-limit' and
        summary['guest_elapsed_ns'] >= 6000000000 and not summary['unsupported_accesses'] and
        not summary['machine_resets'] and not summary['scheduler_resets'] and
        not summary['timed_key_events'] and not summary['timed_touch_events'] and
        not summary['usb_actions'] and not summary['usb_actions_started'] and
        all(summary['exception_counts'][i] == 0 for i in (1, 3, 4)) and
        all(v == 0 for v in summary['fault_state'].values()) and summary['usb_pmu']['fault_count'] == 0 and
        coverage['passed'] and ordered and unchanged and child_unchanged and event_ok)
    materialized = None
    if clean:
        check(sum(x['kind'] == 'delta-export-complete' for x in audit) == 1, 'delta export coverage')
        child.chmod(0o600); materialized = apply_delta(child, out / 'media.delta'); child.chmod(0o444)
    outputs = {n:pin(out/n) for n in ('final.snp', 'media.child.raw', 'media.delta', 'final.ppm',
        'trace.jsonl', 'nand.jsonl', 'summary.json', 'model.log') if (out/n).exists()}
    after = power_observation(outputs['final.snp'], summary, Path(plan['raw']['path']).read_bytes()) if clean else None
    result = dict(schema='si34-vbus-fall-ordinary-run/1', plan=pin(plan_path), model=plan['model_transition']['to_model'],
        returncode=rc, forced_stop=forced, peak_RSS_KiB=peak, wall_seconds=time.monotonic()-start,
        model_segment_clean=clean, summary=summary, source_inputs_unchanged=unchanged,
        child_unchanged_during_guest=child_unchanged, CP15_coverage=coverage,
        ordered_NAND_commits=bool(ordered), NAND_intents=intents, NAND_commits=commits,
        materialized=materialized, outputs=outputs, cable_event_check=event_ok, cable_events=events,
        before_power=plan['before_power'], after_power=after,
        native_PC_observations=[e for e in trace if e.get('kind') == 'pc-watch'],
        chain_interpretation_pending=True, deep_sleep_qualified=False, physical_hardware=False,
        guest_registers_PC_or_RAM_injection=False, host_Reset_requested=False)
    write(out / 'RESULT.json', result)
    print(json.dumps(dict(result=pin(out / 'RESULT.json'), clean=clean, external_event=event_ok,
        native_chain_interpretation_pending=True, after_power=after)))


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for n in ('parent', 'build', 'tests', 'review', 'contract', 'cm24', 'output'):
        p.add_argument('--'+n, type=Path, required=True)
    p.add_argument('--execute', action='store_true'); a = p.parse_args()
    plan = make_plan(a.parent, a.build, a.tests, a.review, a.contract, a.cm24, a.output)
    out = a.output.resolve(); path = out / 'PLAN.json'
    if out.exists(): check(json.loads(path.read_text()) == plan, 'frozen plan differs')
    else: out.mkdir(parents=True); write(path, plan)
    if a.execute: execute(plan, path)
    else: print(json.dumps(dict(plan=pin(path), guest_executed=False, media_copied=False)))


if __name__ == '__main__': main()
