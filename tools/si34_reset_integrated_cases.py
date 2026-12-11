#!/usr/bin/env python3
"""Observe a named reset action from the same accepted integrated Home pair.

Requires a fresh whole-state passive comparison. No raw payload, PC override,
USB command or guest key is supplied. Cold Boot1 runs inherit committed NAND
only. File/container integrity is deliberately a separate read-only comparison.
"""
import argparse
import json
from pathlib import Path
import shutil
from types import SimpleNamespace

from si34_reset_integrated_baseline import source_record
from si34_reset_run import plan, execute, pin
from si34_reset_analyze import analyze
from validate_si34_usb_cable_model import check, exact


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--baseline', type=Path, required=True)
    p.add_argument('--action', choices=('cpu-only', 'whole-model', 'power-cycle-model'), required=True)
    p.add_argument('--output', type=Path, required=True)
    p.add_argument('--execute', action='store_true')
    a = p.parse_args()
    baseline = json.loads(a.baseline.read_text())
    check(baseline['schema'] == 'si34-integrated-reset-passive-result/1' and baseline['passed'] and
          baseline['source_inputs_unchanged'] and not baseline['excluded_guest_or_device_state'],
          'fresh full-state baseline is required')
    exact(baseline['plan'])
    bp = json.loads(Path(baseline['plan']['path']).read_text())
    old = bp['transition']
    transition = source_record(Path(old['accepted_source_root']), Path(old['fresh_build']['path']).parent)
    check(transition == old, 'fresh reset source/build changed since passive comparison')
    for r in bp['inputs'].values():
        exact(r)
    for r in baseline['runs'] + [baseline['observer_result']]:
        exact(r)
    inputs = bp['inputs']
    out = a.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    request = dict(schema='si34-integrated-reset-request/1', baseline=pin(a.baseline),
        baseline_plan=baseline['plan'], inputs=inputs, model=transition['to_model'],
        source_record=transition, action=a.action, trigger='step', trigger_value=0,
        guest_inputs=[], independent_accepted_parent=True, physical_hardware=False,
        whole_model_reset_calls_only_existing_EVENT_RESET=True,
        CM_whole_model_NAND_controller_reset_not_assumed=True,
        physical_power_loss_equivalence=False, runner=pin(__file__))
    (out / 'REQUEST.json').write_text(json.dumps(request, indent=2) + '\n')
    if not a.execute:
        print(json.dumps(dict(plan=pin(out / 'REQUEST.json'), guest_executed=False)))
        return
    check(shutil.disk_usage(out).free >= 2200 * 1024 * 1024, 'independent reset capture disk bound')
    child = out / 'media.input.raw'
    with Path(inputs['NAND']['path']).open('rb') as src, child.open('xb') as dst:
        shutil.copyfileobj(src, dst, 1024 * 1024)
    child.chmod(0o444)
    check(pin(child)['sha256'] == inputs['NAND']['sha256'], 'independent copy differs')
    check(child.stat().st_ino != Path(inputs['NAND']['path']).stat().st_ino, 'copy aliases source')
    args = SimpleNamespace(action=a.action, trigger='step', value=0, occurrence=1,
        binary=Path(transition['to_model']['path']), boot1=Path(inputs['boot1']['path']), nand=child,
        fixed_time=Path(inputs['fixed_time']['path']), snapshot=Path(inputs['snapshot']['path']),
        payload=None, entry=None, guest_us=60000000, max_instructions=4000000000,
        wall_seconds=180, rss_mib=768, watch_pc=[0, 0x11800000, 0x10000000], key=[])
    first_dir = out / 'segment-0'
    first = execute(plan(args, first_dir), first_dir)
    segments = [first]
    directories = [first_dir]
    if a.action == 'power-cycle-model' and first['capture_complete']:
        before = next(x for x in first['phases'] if x['observation']['phase'] == 'before-event')
        frozen = Path(before['media']['path'])
        frozen.chmod(0o444)
        second_dir = out / 'segment-1-cold-boot1'
        second = execute(plan(args, second_dir, action='none', trigger='none', nand=frozen, cold=True), second_dir)
        segments.append(second)
        directories.append(second_dir)
    analyses = []
    for i, directory in enumerate(directories):
        path = out / ('ANALYSIS-' + str(i) + '.json')
        report = analyze(directory, path)
        analyses.append(dict(path=pin(path), report=report))
    first_analysis = analyses[0]['report']
    phases = {x['phase']:x for x in first_analysis['phases']}
    before = phases.get('before-event')
    after_name = {'cpu-only':'after-cpu-only', 'whole-model':'whole-model-reset-return'}.get(a.action)
    checks = {}
    if before and after_name and after_name in phases:
        after = phases[after_name]
        b, c = before['volatile_observation'], after['volatile_observation']
        checks.update(NAND_unchanged_at_boundary=before['media']['sha256'] == after['media']['sha256'],
            controller_fields_preserved=b['nand_controller'] == c['nand_controller'],
            CPU_reset_fields=not any(c['registers']) and c['cpsr'] == 0xd3 and c['control'] == 0x50078 and
                c['ttbr'] == c['domain'] == c['pc'] == 0)
        if a.action == 'cpu-only':
            checks.update(all_SDRAM_preserved=before['memory']['SDRAM_sha256'] == after['memory']['SDRAM_sha256'],
                whole_machine_scheduler_counters_preserved=b['machine_resets'] == c['machine_resets'] and
                    b['scheduler_resets'] == c['scheduler_resets'])
        else:
            checks.update(all_SDRAM_cleared=after['memory']['SDRAM_nonzero_bytes'] == 0,
                whole_machine_scheduler_counters_increment_once=c['machine_resets'] == b['machine_resets'] + 1 and
                    c['scheduler_resets'] == b['scheduler_resets'] + 1)
    elif a.action == 'power-cycle-model' and len(segments) == 2:
        initial = analyses[1]['report']['phases'][0]
        cold_plan = json.loads(Path(segments[1]['plan']['path']).read_text())
        checks.update(expected_process_exit=first['returncode'] == 86 and first['expected_process_cut_observed'],
            committed_NAND_only_inherited=before['media']['sha256'] == initial['media']['sha256'],
            no_volatile_snapshot_or_payload_resumed=cold_plan['cold_boot1_start'] and
                not cold_plan['cpu_state_from_snapshot'] and not cold_plan['raw_payload_intervention'],
            cold_CPU_and_SDRAM=initial['pc'] == '0x0' and initial['memory']['SDRAM_nonzero_bytes'] == 0)
    last = segments[-1]
    watches = (last['summary'] or {}).get('pc_watches', [])
    boot = all(any(w['pc'] == pc and w['hits'] for w in watches) for pc in (0, 0x11800000, 0x10000000))
    final = last['phases'][-1] if last['phases'] else None
    unchanged = all(pin(r['path']) == r for r in inputs.values())
    report = dict(schema='si34-integrated-reset-case/1', request=pin(out / 'REQUEST.json'),
        action=a.action, source_inputs_unchanged=unchanged, boundary_checks=checks,
        boundary_contract_passed=bool(checks) and all(checks.values()),
        actual_Boot1_Boot2_stock_entry_reached=boot, final_guest_segment_clean=last['normal_guest_segment_clean'],
        segments=[pin(d / 'result.json') for d in directories], analyses=[x['path'] for x in analyses],
        final_observed_pair=dict(snapshot=final['snapshot'], NAND=final['media']) if final else None,
        no_failed_child_resumed=True, whole_system_acceptance=False, read_only_file_inventory_pending=True,
        physical_hardware=False, physical_power_loss_equivalence=False, electrical_torn_page_modeled=False)
    (out / 'RESULT.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(dict(result=pin(out / 'RESULT.json'), boundary=report['boundary_contract_passed'],
                          boot=boot, clean=report['final_guest_segment_clean'])))


if __name__ == '__main__':
    main()
