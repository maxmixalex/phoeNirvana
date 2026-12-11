#!/usr/bin/env python3
"""Host-only audit of existing committed-media cold metadata; never an admission.

No NAND, snapshot, model process or firmware is opened. Metadata pins establish
which historical records were inspected, not that their archived payloads are
currently present. The existing planner is re-evaluated with a metadata-only
pin provider; its module globals and frozen source are not changed.
"""
import argparse
import collections
import hashlib
import json
from pathlib import Path
from types import FunctionType, SimpleNamespace

import si34_reset_run as reset

MODEL = 'ec55244f4a56abfab0b864c12d36474b5296e195e109a8780479fce9345d34e6'
BOOT1 = '0a911a688af9522b6987aa62cf455f592dc37613c44e98de1507bb80d8b94f80'
PLANNER = 'b6dec13bdbd503abb6694b6d9cb1fde847bda21419cf95eb311c3b89dd340380'
FIXED_TIME = '4dd13a0e6ef5fe0be45dfcd8a980b4eea3e85c1766109c753cd88018692b2428'
GEOMETRY = 2112 * 65536


def require(ok, message):
    if not ok:
        raise ValueError(message)


def pin_small(path):
    path = Path(path).resolve(strict=True)
    require(path.is_file() and path.stat().st_size <= 4 << 20, 'not a small metadata/source input')
    require(path.suffix in ('.json', '.jsonl', '.py', '.inc', '.md', '.cpp'), 'payload input forbidden')
    data = path.read_bytes()
    return dict(path=str(path), bytes=len(data), sha256=hashlib.sha256(data).hexdigest())


def regenerate_cold(cut, cold, committed):
    """Re-run the real planner, with declared historical pins instead of file IO."""
    require(pin_small(reset.__file__)['sha256'] == PLANNER, 'planner source changed')
    roles = cut['input_roles']
    require(roles['binary']['sha256'] == MODEL and roles['boot1']['sha256'] == BOOT1 and
            roles['fixed_time']['sha256'] == FIXED_TIME and cut['tool']['sha256'] == PLANNER,
            'historical source family changed')
    require(cold['tool'] == cut['tool'], 'cold planner provenance differs')
    argv = cold['argv']
    require(argv.count('--trace') == 1, 'ambiguous trace path')
    out = Path(argv[argv.index('--trace') + 1]).parent
    pins = {p['path']: p for p in [roles['binary'], roles['boot1'], roles['fixed_time'], committed]}
    pins[reset.__file__] = cut['tool']

    def declared_pin(path):
        require(str(path) in pins, 'planner attempted to inherit an undeclared input')
        return dict(pins[str(path)])

    # Separate function globals: no monkey-patching of the shared/reset module.
    planner = FunctionType(reset.plan.__code__, dict(reset.plan.__globals__, pin=declared_pin),
                           reset.plan.__name__, reset.plan.__defaults__)
    args = SimpleNamespace(binary=Path(roles['binary']['path']), boot1=Path(roles['boot1']['path']),
        nand=Path(roles['nand']['path']), fixed_time=Path(roles['fixed_time']['path']),
        snapshot=Path(roles['snapshot']['path']), payload=Path('/forbidden-payload'),
        entry=0x114fa300, key=[[1, 0, 1, 1]], action='power-cycle-model', trigger='pc',
        value=cut['trigger_value'], occurrence=int(cut['environment']['PN_SI34_OCCURRENCE']),
        guest_us=60000000, max_instructions=12000000000, wall_seconds=360, rss_mib=768,
        watch_pc=[0, 0x11800000, 0x10000000])
    # Deliberate sentinel snapshot/payload/entry/key prove cold=True drops them.
    return planner(args, out, action='none', trigger='none', nand=Path(committed['path']), cold=True)


def cut_prefix(rows, phases):
    """Check a PC-cut audit prefix, not full media reconstruction/coverage."""
    require(rows and rows[0].get('kind') == 'audit-start' and
            rows[0].get('schema') == 'legacy-cm-nand-audit/2-mva-runs' and
            rows[0].get('mutation_semantics_changed') is False, 'audit origin differs')
    allowed = {'snapshot-resume-begin', 'deinitialize', 'initialize', 'nand-command',
               'mutation-intent', 'mutation-committed', 'snapshot-suspend'}
    pending = None
    counts = collections.Counter()
    suspends = []
    for seq, row in enumerate(rows[1:], 1):
        kind = row.get('kind')
        require(kind in allowed and row.get('seq') == seq, 'unknown event or sequence gap')
        if pending is not None:
            require(kind == 'mutation-committed', 'mutation interrupted before commit')
        if kind == 'mutation-intent':
            require(row.get('operation') in ('program', 'erase') and row.get('write_enabled') is True,
                    'mutation intent invalid')
            pending = row
        elif kind == 'mutation-committed':
            require(pending is not None and all(row.get(k) == pending.get(k) for k in ('pc_raw', 'row')),
                    'commit does not match preceding intent')
            if pending['operation'] == 'program':
                require(row['value'] == 0x10 and row['state'] == 0x80 and
                        row['column'] == pending['column'], 'program commit state differs')
            else:
                # flash.cpp passes column=0 for erase intent; event retains the
                # controller's previous column. It is not an erase address.
                require(row['value'] == 0xd0 and row['state'] == 0x60 and
                        pending['column'] == 0 and pending['row'] % 64 == 0 and
                        pending['bytes'] == 2112 * 64, 'erase commit state differs')
            counts[pending['operation']] += 1
            pending = None
        elif kind == 'snapshot-suspend':
            suspends.append((row, sum(counts.values())))
    require(pending is None and rows[-1]['kind'] == 'snapshot-suspend', 'not a completed capture prefix')
    require(len(suspends) == len(phases) == 2, 'capture/audit count differs')
    for (row, count), phase in zip(suspends, phases):
        obs = phase['observation']
        require(row['pc_raw'] == obs['pc'] and count == obs['nand_mutation_ordinal'],
                'capture PC or mutation ordinal differs')
        for key in ('state', 'row', 'column', 'dirty_blocks'):
            require(row[key] == obs['nand_controller'][key], 'controller capture/audit mismatch')
    return dict(prefix_to_last_capture_checked=True, records=len(rows), committed=dict(counts),
                normal_coverage_footer_present=False, full_media_reconstruction_checked=False)


def bind_historical(cut, result, cold, audit_rows):
    require(cut['schema'] == cold['schema'] == 'si34-reset-segment-plan/1' and
            result['schema'] == 'si34-reset-segment-result/1', 'schema differs')
    require(cut['action'] == 'power-cycle-model' and cut['trigger'] == 'pc' and
            cut['cpu_state_from_snapshot'] is True and cut['raw_payload_intervention'] is False,
            'not an observed PC cut followed by a separate cold process')
    require(cut['physical_execution'] is False and cut['torn_electrical_programming_modeled'] is False,
            'scope changed')
    require(result['returncode'] == 86 and result['forced_stop'] is None and
            all(result[k] is True for k in ('capture_complete', 'inputs_unchanged',
                'initial_media_matches_requested_input', 'expected_process_cut_observed', 'named_action_completed')),
            'no complete expected process cut')
    phases = result['phases']
    require([p['observation']['phase'] for p in phases] == ['initial', 'before-event'],
            'unexpected capture sequence')
    obs = phases[1]['observation']
    require(obs['action'] == 'power-cycle-model' and obs['trigger'] == 'pc' and
            obs['pc'] == cut['trigger_value'] == obs['trigger_value'] and obs['event_fired'] is True and
            obs['inside_device_handler'] is False and obs['snapshot_resume_eligible'] is True and
            obs['persistent_model_boundary'] == 'completed atomic program/erase commands' and
            obs['physical_power_loss_equivalence'] is False and
            obs['torn_electrical_programming_modeled'] is False, 'not the requested instruction boundary')
    require(all(p['media']['bytes'] == GEOMETRY for p in phases), 'media geometry changed')
    require(phases[0]['media']['sha256'] == cut['input_roles']['nand']['sha256'], 'initial source differs')
    expected = regenerate_cold(cut, cold, phases[1]['media'])
    require(cold == expected, 'cold command/environment/roles differ from the real cold planner')
    prefix = cut_prefix(audit_rows, phases)
    return dict(schema='cm-log-cold-historical-metadata-binding/1', metadata_binding_passed=True,
        actual_planner_regenerated=True, cut_PC=hex(obs['pc']), cut_prefix=prefix,
        archived_media_bytes_revalidated=False, snapshot_bytes_revalidated=False,
        cold_process_executed_this_run=False, new_log_boundary_observed=False,
        model_segment_accepted=False, whole_system_acceptance=False,
        physical_power_loss_equivalence=False, execution_authorized=False)


def review(workspace):
    workspace = Path(workspace).resolve(strict=True)
    sources = []
    def read(relative):
        p = workspace / relative
        sources.append(pin_small(p))
        return json.loads(p.read_text())
    historical = []
    for boundary in ('payload', 'descriptor'):
        base = f'reset-transaction-r1/cut-{boundary}-r1'
        cut = read(base + '/segment-0/plan.json')
        result = read(base + '/segment-0/result.json')
        cold = read(base + '/segment-1-cold-boot1/plan.json')
        require(result['plan'] == sources[-3], 'cut result names different plan')
        audit_path = workspace / base / 'segment-0/nand.jsonl'
        sources.append(pin_small(audit_path))
        rows = [json.loads(x) for x in audit_path.read_text().splitlines()]
        bound = bind_historical(cut, result, cold, rows)
        cold_result = read(base + '/segment-1-cold-boot1/result.json')
        analysis = read(base + '/ANALYSIS-1.json')
        require(cold_result['plan'] == next(x for x in sources if x['path'] == str(workspace / base / 'segment-1-cold-boot1/plan.json')),
                'cold result names another plan')
        require(analysis['result'] == sources[-2], 'cold analysis names another result')
        require(cold_result['returncode'] == 0 and cold_result['normal_guest_segment_clean'] is True and
                analysis['audit_complete_footer'] is True and
                analysis['phases'][0]['memory']['SDRAM_nonzero_bytes'] == 0 and
                analysis['phases'][0]['volatile_observation']['pc'] == 0 and
                analysis['phases'][0]['media']['sha256'] == result['phases'][1]['media']['sha256'],
                'historical cold metadata disagrees')
        require(all(any(w['pc'] == pc and w['hits'] > 0 for w in analysis['pc_watches'])
                    for pc in (0, 0x11800000, 0x10000000)), 'historical boot entry missing')
        reopen = read(f'reset-recovery-ui-r1/{boundary.upper()}-REOPEN.json')
        require(reopen['passed'] is True and reopen['strict_reopen_completed'] is True and
                reopen['startup_completed_and_lease_released'] is True and
                reopen['actual_legacy_open_calls'] == 0 and reopen['whole_system_acceptance'] is False,
                'historical Save strict reopen metadata differs')
        historical.append(dict(boundary=boundary, binding=bound,
            historical_cold_metadata_consistent=True, historical_Save_reopen_metadata_consistent=True,
            logfs_semantics_proven=False))
    files = read('reset-recovery-ui-r1/FILES.json')
    require(files['schema'] == 'si34-reset-cut-native-file-comparison/1' and
            files['selected_strict_reopen_and_outer_preservation_cases_passed'] is True and
            files['whole_system_acceptance'] is False and
            all(c['all_unrelated_outer_entries_and_contents_equal'] is True for c in files['cases']),
            'historical outer inventory report differs')
    root = Path(__file__).resolve().parents[1]
    for relative in ('tools/audit_cm_log_cold_contract.py', 'tests/test_cm_log_cold_contract.py',
                     'docs/CM-LOG-COLD-CONTRACT.zh-CN.md',
                     'tools/si34_reset_run.py', 'tools/si34_reset_analyze.py',
                     'tools/si34_reset_integrated_baseline.py', 'tools/si34_reset_integrated_cases.py',
                     'tools/si34_reset_save_cut.py',
                     'tools/si34_reset_recovery_ui.py', 'tools/si34_reset_reopen_report.py',
                     'tools/si34_launcher_handoff/installed_launcher.py',
                     'tools/si34_launcher_handoff/promotion_recovery.py',
                     'tools/si34_launcher_handoff/installed_runtime_revision.py',
                     'docs/CM-LOG-INIT-CONSISTENCY.zh-CN.md'):
        sources.append(pin_small(root / relative))
    for relative in ('reset-checks/build-r1/reset_frontend.inc', 'reset-checks/build-r1/reset_flash.inc',
        'reset-checks/build-r1/core-usb-pmu-pl022-v2/flash.cpp',
        'reset-checks/build-r1/core-usb-pmu-pl022-v2/nand_audit.inc',
        'reset-checks/build-r1/build.json', 'builds/integrated-standard-r6/launcher/BUILD.json',
        'builds/integrated-standard-r6/CANDIDATE.json',
        'log-init-consistency-r3/RESULT.json',
        'phoe-roundtrip-plan/tools/plan_standard_roundtrip.py'):
        sources.append(pin_small(workspace / relative))
    return dict(schema='cm-log-cold-contract-review/1', sources=sources, historical=historical,
        historical_outer_inventory_report_consistent=True,
        proposed_boundary={'pc':'0x114fa300','meaning':'first successful prefill commit and length check, before pnraw/pnlog registration',
            'actual_observation_exists':False,'classification':'new normal-entry experiment, not replay of an old cut'},
        missing=['fresh r6 observer passive/source binding', 'actual first-prefill boundary and native return/transaction proof',
            'full cut-media audit/delta/export verification with explicit intentional-exit prefix rules',
            'new cold Home and installed-revision Launcher ancestry admission',
            'bounded native LOGFS/LFTL callback observation and full inner/outer inventory',
            'normal close and independent second cold reopen'],
        inherited_minimum_free_MiB=2200, model_execution=False, full_media_copied=False,
        media_or_snapshot_opened=False, new_cold_contract_complete=False,
        model_segment_accepted=False, whole_system_acceptance=False, execution_authorized=False)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--workspace', type=Path, required=True)
    p.add_argument('--output', type=Path, required=True)
    a = p.parse_args()
    report = review(a.workspace)
    a.output.parent.mkdir(parents=True, exist_ok=True)
    with a.output.open('x') as f:
        json.dump(report, f, indent=2, ensure_ascii=False)
        f.write('\n')
    print(json.dumps(dict(output=pin_small(a.output), execution_authorized=False)))


if __name__ == '__main__':
    main()
