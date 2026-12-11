#!/usr/bin/env python3
"""Verify one observed idle CPU-only reset boundary, without running a guest."""
import argparse
import hashlib
import json
from pathlib import Path

from si34_reset_run import pin
from verify_si2_runtime_state import Snapshot


def require(ok, why):
    if not ok:
        raise ValueError(why)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    for name in ('segment', 'analysis', 'stock-raw', 'output'):
        ap.add_argument('--' + name, type=Path, required=True)
    args = ap.parse_args()
    result = json.loads((args.segment / 'result.json').read_text())
    analysis = json.loads(args.analysis.read_text())
    plan = json.loads(Path(result['plan']['path']).read_text())
    require(pin(args.segment / 'result.json') == analysis['result'], 'analysis binds another result')
    require(pin(result['plan']['path']) == result['plan'], 'plan changed')
    require(plan['action'] == 'cpu-only' and plan['trigger'] == 'step' and plan['trigger_value'] == 0,
            'not the requested single idle CPU reset')
    require(result['capture_complete'] and result['normal_guest_segment_clean'], 'unclean/incomplete capture')
    require([p['observation']['phase'] for p in result['phases']] ==
            ['initial', 'before-event', 'after-cpu-only', 'final'], 'unexpected phase sequence')
    for phase in result['phases']:
        for name in ('media', 'snapshot', 'metadata'):
            require(pin(phase[name]['path']) == phase[name], 'phase artifact changed')
        require(json.loads(Path(phase['metadata']['path']).read_text()) == phase['observation'], 'metadata differs')
    initial, before, after, final = result['phases']
    states = [x['observation'] for x in (initial, before, after)]
    require(all(x['instructions'] == x['nand_mutation_ordinal'] == 0 and
                not x['inside_device_handler'] for x in states), 'non-idle pre-reset activity')
    cpu_keys = ('registers', 'cpsr', 'control', 'ttbr', 'domain', 'pc')
    require(all(states[0][k] == states[1][k] for k in cpu_keys), 'CPU changed before the event')
    require(not any(states[2]['registers']) and states[2]['cpsr'] == 0xd3 and
            states[2]['control'] == 0x50078 and states[2]['pc'] == states[2]['ttbr'] == states[2]['domain'] == 0,
            'CPU reset state differs')
    for key in ('nand_controller', 'machine_resets', 'scheduler_resets'):
        require(states[0][key] == states[1][key] == states[2][key], 'reset changed ' + key)
    require(all(x['programs_in_interval'] == x['erases_in_interval'] == 0 for x in analysis['comparisons'][:2]),
            'pre-reset NAND audit activity')
    snapshots = [Snapshot(Path(p['snapshot']['path']), dict(nand=4232, arm=204, cpu_events=4))
                 for p in (initial, before, after)]
    ram_hash = hashlib.sha256()
    for offset in range(0, 32 << 20, 65536):
        chunks = [s.physical(0x10000000 + offset, 65536) for s in snapshots]
        require(chunks[0] == chunks[1] == chunks[2], 'RAM differs at offset ' + hex(offset))
        ram_hash.update(chunks[0])
    for snapshot in snapshots:
        snapshot.finish()
    media_paths = [Path(plan['input_roles']['nand']['path']),
                   *(Path(p['media']['path']) for p in (initial, before, after))]
    media_hash = hashlib.sha256()
    handles = [p.open('rb') for p in media_paths]
    try:
        for offset in range(0, 138412032, 135168):
            chunks = [f.read(135168) for f in handles]
            require(all(len(c) == 135168 for c in chunks) and all(c == chunks[0] for c in chunks),
                    'NAND differs at offset ' + hex(offset))
            media_hash.update(chunks[0])
        require(all(not f.read(1) for f in handles), 'oversize NAND')
    finally:
        for handle in handles:
            handle.close()
    require(pin(media_paths[0]) == plan['input_roles']['nand'], 'source NAND changed')
    require(all(any(w['pc'] == pc and w['hits'] >= 1 for w in analysis['pc_watches'])
                for pc in (0, 0x11800000, 0x10000000)), 'missing actual boot PC')
    summary = result['summary']
    require(summary['machine_resets'] == summary['scheduler_resets'] == 0, 'additional whole-model reset')
    reference = pin(args.stock_raw)
    require(reference['sha256'] == 'c4adaaf100a51a015587ed788f32fad77c4452dca1cc94ca644db08de5a3477d',
            'unknown stock reference')
    snapshot = Snapshot(Path(final['snapshot']['path']), dict(nand=4232, arm=204, cpu_events=4))
    code_regions = []
    with args.stock_raw.open('rb') as raw:
        for address, size in ((0x10000000, 4096), (0x10360000, 65536), (0x10390000, 65536)):
            actual = snapshot.physical(address, size)
            raw.seek(address - 0x10000000)
            require(actual == raw.read(size), 'stock code region differs')
            code_regions.append(dict(address=hex(address), bytes=size,
                                     sha256=hashlib.sha256(actual).hexdigest(), equal=True))
    snapshot.finish()
    console = (args.segment / 'console.log').read_bytes()
    banners = ('Boot Loader Stage 1 (3.00.99)', 'Boot Loader Stage 2 (3.10.16)',
               'System build date: Aug 14 2011, 10:56:18')
    require(all(x.encode() in console for x in banners), 'missing stock boot banner')
    report = dict(schema='si34-single-idle-cpu-reset-observed-boundary/1', passed=True,
        result=pin(args.segment/'result.json'), analysis=pin(args.analysis), tool=pin(__file__),
        phases=result['phases'], all_RAM_bytes_compared=32 << 20, RAM_sha256=ram_hash.hexdigest(),
        NAND_bytes_compared_per_artifact=138412032, NAND_artifacts_compared=4,
        NAND_sha256=media_hash.hexdigest(), initial_before_after_RAM_byte_equal=True,
        source_initial_before_after_NAND_byte_equal=True, pre_event_instructions=0,
        pre_event_NAND_mutations=0, CPU_reset_fields_verified=True, controller_preserved=True,
        machine_scheduler_reset_counters_preserved=True, boot_pc_watches=analysis['pc_watches'],
        console=pin(args.segment/'console.log'), actual_boot_banners=list(banners),
        stock_reference=reference, actual_stock_code_regions=code_regions,
        final_media=final['media'], committed_mutations=analysis['committed_mutations'],
        native_file_inventory_compared=False, new_OS_files_read_back=False,
        normal_exit_proven=False, physical_reset_button_equivalence=False,
        power_loss_equivalence=False, full_crash_matrix=False)
    with args.output.open('x') as f:
        json.dump(report, f, indent=2)
        f.write('\n')
    print(json.dumps(dict(passed=True, output=str(args.output), files_verified=False)))


if __name__ == '__main__':
    main()
