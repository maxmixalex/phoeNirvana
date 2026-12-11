#!/usr/bin/env python3
"""Read the actual off/wake run, off checkpoint RAM and frozen observations."""
import argparse
import gzip
import hashlib
import json
from pathlib import Path
import struct
from collections import Counter
from si3_runtime_evidence import STATS
from si34_resident_state import inspect_private_state


def pin(path):
    p = Path(path).resolve(strict=True)
    return dict(path=str(p), bytes=p.stat().st_size,
                sha256=hashlib.sha256(p.read_bytes()).hexdigest())


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--plan', type=Path, required=True)
    ap.add_argument('--output', type=Path, required=True)
    args = ap.parse_args()
    plan = json.loads(args.plan.read_text())
    directory = Path(plan['output'])
    parent = json.loads(Path(plan['parent']['path']).read_text())
    result = json.loads((directory / 'result.json').read_text())
    runtime = json.loads(Path(plan['runtime']['path']).read_text())
    off = json.loads((directory / 'off-observe/summary.json').read_text())
    off_receipt = json.loads((directory / 'off-observe/RESULT.json').read_text())
    assert result['model_segment_accepted'] and result['inputs_unchanged']
    assert off_receipt['instructions'] == 0 and off_receipt['inputs_unchanged']
    ram = (directory / 'sample-000.ram.bin').read_bytes()
    assert len(ram) == 32 * 1024 * 1024
    pages = {p['va']: p for p in runtime['physical_pages']}

    def physical(address, count):
        assert 0x10000000 <= address and address + count <= 0x12000000
        return ram[address - 0x10000000:address - 0x10000000 + count]

    def private(address, count):
        data = b''
        while count:
            page = pages[address & ~4095]
            assert page['mapped']
            length = min(count, 4096 - (address & 4095))
            data += physical(page['pa'] + (address & 4095), length)
            address += length
            count -= length
        return data

    stats = dict(zip(STATS, struct.unpack('<20I', private(runtime['service_symbols']['pnr_stats'], 80))))
    off_private = inspect_private_state(runtime,
        physical(runtime['reserved_start'], runtime['reserved_end'] - runtime['reserved_start']),
        private, stats)
    gate = {name: struct.unpack('<I', physical(runtime['symbols']['pnsg_' + name], 4))[0]
            for name in ('calls', 'ready', 'busy', 'fault', 'closed', 'last_op', 'last_lba')}
    endpoints = dict(parent=parent['resident_checks']['service'],
                     off_6s=stats, final=result['resident_checks']['service'])
    deltas = {phase: {key: endpoints[after][key] - endpoints[before][key]
                     for key in ('calls', 'reads', 'writes', 'syncs', 'lower_calls',
                                 'allocation_calls', 'allocation_failures')}
              for phase, before, after in (('parent_to_off', 'parent', 'off_6s'),
                                          ('off_to_final', 'off_6s', 'final'))}
    trace = directory / 'trace.jsonl.gz'
    with gzip.open(trace, 'rt') as stream:
        rows = [json.loads(line) for line in stream]
    power = [x for x in rows if x['kind'] == 'power-state']
    pwm = [x for x in rows if x['kind'] == 'pwm-fullword-event']
    complete = [x for x in rows if x['kind'] == 'si3-gateway-return' and x['layer'] == 'complete-call']
    watches = {row['pc']: row for row in result['summary']['pc_watches']}
    frames = [json.loads(p.read_text()) for p in sorted(directory.glob('frame-*.json'))]
    a = next(x for x in frames if x['requested_ns'] == 4000000000)
    b = next(x for x in frames if x['requested_ns'] == 7000000000)
    stable = ('clocks', 'wake_mask', 'disable', 'disable2', 'on_irq_enabled')
    pmu_stable = all(all(x[k] == power[0][k] for k in stable) for x in power)
    report = dict(schema='si34-normal-power-observation/1',
        plan=pin(args.plan), run=pin(directory / 'result.json'),
        off_observation=pin(directory / 'off-observe/RESULT.json'),
        off_checkpoint_RAM=pin(directory / 'sample-000.ram.bin'),
        analyzer=pin(Path(__file__)),
        model_segment_accepted=result['model_segment_accepted'],
        model_and_runtime_modified=False, no_reset_requested=True,
        actual_resets=result['summary']['machine_resets'],
        actual_scheduler_resets=result['summary']['scheduler_resets'],
        PMU_fields_unchanged=pmu_stable, power_transitions=power,
        actual_PWM_writes=pwm,
        off_CPU=dict(pc=off['pc'], cpsr=off['cpsr'], interrupt_state=off['interrupt_state'],
                     clock_rates=off['schedule']['clock_rates'],
                     scheduled_LCD_disabled=off['schedule']['items'][2]['second'] == -1),
        off_interval_4s_to_7s=dict(guest_ns=b['applied_ns'] - a['applied_ns'],
            instructions=b['instructions'] - a['instructions'],
            IRQs=b['exception_counts'][6] - a['exception_counts'][6],
            scheduler_event_deltas=[y - x for x, y in zip(a['scheduler_event_counts'], b['scheduler_event_counts'])]),
        storage_endpoints=endpoints, storage_deltas=deltas, off_gateway=gate,
        off_private_state=off_private,
        complete_gateway_operations=dict(Counter(x['op'] for x in complete)),
        all_observed_gateway_returns_restored=all(x['state_restored'] and x['result'] == 0 for x in complete),
        native_sync_hits=watches[runtime['symbols']['pnvb_sync']]['hits'],
        terminal_shutdown_hits=watches[runtime['symbols']['pnsg_shutdown']]['hits'],
        WFI_hits={hex(pc): watches[pc]['hits'] for pc in plan['static_WFI_candidates']},
        NAND_mutations=result['physical_media']['mutation_intents'],
        strict_resident_endpoint=result['resident_checks']['passed'],
        paired_state=result['paired_state'],
        framebuffer_visual_review_separate=True,
        observed_scope='Native display-off plus scheduled ARM idle and native file synchronization; normal ON wake resumes the same OS state',
        deep_sleep_proven=False, electrical_power_proven=False,
        terminal_resident_shutdown_executed=(False if
            watches[runtime['symbols']['pnsg_shutdown']]['hits'] == 0 else None),
        stock_OS_return=False,
        outside_file_inventory_after_this_segment=False,
        transaction_protocol1_corruption_gap_unchanged=True)
    args.output.write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({k: report[k] for k in ('PMU_fields_unchanged', 'off_interval_4s_to_7s',
        'storage_deltas', 'native_sync_hits', 'terminal_shutdown_hits', 'NAND_mutations')}))


if __name__ == '__main__':
    main()
