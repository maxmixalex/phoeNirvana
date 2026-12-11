#!/usr/bin/env python3
"""Compare observed off/wake intervals without equating LCD-off with deep sleep."""
import argparse
import gzip
import hashlib
import json
from pathlib import Path


def pin(path):
    p = Path(path).resolve(strict=True)
    return {'path': str(p), 'bytes': p.stat().st_size,
            'sha256': hashlib.sha256(p.read_bytes()).hexdigest()}


def inspect(path):
    result = json.loads(path.read_text())
    assert result['model_segment_accepted'] and result['clean_model_segment']
    assert result['source_inputs_unchanged'] and result['NAND_audit_complete']
    assert result['NAND_intent_commit_order_valid'] and result['returncode'] == 0
    directory = path.parent
    plan = json.loads((directory / 'PLAN.json').read_text())
    frames = [json.loads(p.read_text()) for p in sorted(directory.glob('frame-*.json'))]
    trace = directory / 'trace.jsonl.gz'
    with gzip.open(trace, 'rt') as stream:
        power = [x for line in stream if (x := json.loads(line)).get('kind') == 'power-state']
    assert power and len(frames) == 7
    intervals = []
    for start, stop in ((4, 7), (14, 16)):
        before = next(x for x in frames if x['requested_ns'] == start * 10**9)
        after = next(x for x in frames if x['requested_ns'] == stop * 10**9)
        assert before['lcd_control'] & 1 == 0 and after['lcd_control'] & 1 == 0
        intervals.append({'start_guest_seconds': start, 'end_guest_seconds': stop,
            'instructions': after['instructions'] - before['instructions'],
            'IRQs': after['exception_counts'][6] - before['exception_counts'][6],
            'LCD_events': after['scheduler_event_counts'][2] - before['scheduler_event_counts'][2]})
    visible = [next(x for x in frames if x['requested_ns'] == sec * 10**9) for sec in (1, 10, 19)]
    assert all(x['lcd_control'] & 1 for x in visible)
    fields = ('clocks', 'wake_mask', 'disable', 'disable2', 'on_irq_enabled')
    unchanged = all(all(x[k] == power[0][k] for k in fields) for x in power)
    assert result['summary']['machine_resets'] == 0
    assert result['summary']['scheduler_resets'] == 0
    return {'result': pin(path), 'plan': pin(directory / 'PLAN.json'),
            'model': plan['inputs']['model'], 'starting_pair': {
                'snapshot': plan['inputs']['snapshot'],
                'NAND': result['materialized_media']['before']},
            'final_pair': result['paired_state'], 'UI': plan['UI'],
            'off_intervals': intervals, 'PMU_fields_unchanged': unchanged,
            'clock_rates': result['summary']['schedule']['clock_rates'],
            'NAND_mutation_intents': result['NAND_mutation_intents'],
            'NAND_completed_mutations': result['NAND_commits'],
            'guest_instructions_total': result['summary']['instructions'],
            'host_elapsed_seconds': result['elapsed_seconds'],
            'ordinary_two_off_wake_cycles_observed': True,
            'USB_detach_event_exercised': False,
            'guest_state_or_PC_injected': False, 'reset_requested': False,
            'deep_sleep_proven': False, 'physical_power_measured': False,
            'full_file_inventory_verified_after_run': False}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--stock', type=Path, required=True)
    p.add_argument('--candidate', type=Path, required=True)
    p.add_argument('--output', type=Path, required=True)
    a = p.parse_args()
    stock, candidate = inspect(a.stock), inspect(a.candidate)
    assert stock['model']['sha256'] == candidate['model']['sha256']
    assert stock['UI'] == candidate['UI']
    report = {'schema': 'phoe-si34-stock-off-wake-comparison/1',
        'stock31': stock, 'historical_1792_OS64': candidate,
        'same_model_and_key_timing': True,
        'power_model_scope': 'CM wake_mask is stored but not used to enter EVENT_SLEEP; '
            'EVENT_SLEEP entry is in the CXII model branch. SDRAM self-refresh electricity is not modeled.',
        'interpretation': 'Both original3.1 and historical OS6.4 continue instructions and IRQs '
            'with unchanged clocks while LCD scheduling is disabled. Neither run proves deep sleep.',
        'performance_control_limits': ['Stock3.1 UI is Chinese; OS6.4 is English.',
            'Independent filesystems and runtime states; mutation counts are observations, not write amplification.',
            'No cable-detach event or extended deep-sleep delay was exercised.',
            'Host elapsed time and guest instruction counts are not physical hardware speed or energy.'],
        'complete_system_acceptance': False, 'hardware_admitted': False,
        'tool': pin(__file__)}
    with a.output.open('x') as f:
        json.dump(report, f, indent=2)
        f.write('\n')
    print(json.dumps({key: report[key]['off_intervals'] for key in
                      ('stock31', 'historical_1792_OS64')}, indent=2))


if __name__ == '__main__':
    main()
