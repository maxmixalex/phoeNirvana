#!/usr/bin/env python3
"""Observe native new-file publication and optional independent fresh read."""
import argparse
import copy
import gzip
import json
from pathlib import Path

from run_si2_ui_step import compile_plan
from si34_memory_pressure import inspect as memory_inspect
from verify_si2_runtime_state import pin, require, same_pin


def inspect(run, fresh=None):
    root = run.parent
    result = json.loads((run / 'result.json').read_text())
    invocation = json.loads((run / 'invocation.json').read_text())
    require(result['model_segment_accepted'] is True, 'normal run was not accepted')
    require(same_pin(pin(run / 'invocation.json'), result['invocation']), 'invocation differs')
    runtime_pin = invocation['input_roles']['runtime']
    require(same_pin(pin(runtime_pin['path']), runtime_pin), 'runtime differs')
    runtime = json.loads(Path(runtime_pin['path']).read_text())
    require(runtime['reserved_end'] - runtime['reserved_start'] == 2 << 20, 'reservation changed')
    compat = next(p for p in runtime['compatibility_patches'] if p.get('mode') == 'staged-no-replace-v1')
    before = json.loads((root / 'normal-python-open.json').read_text())
    saving = json.loads((root / 'normal-python-saved.json').read_text())
    combined = json.loads((root / 'normal-python-combined.json').read_text())
    expected_events = copy.deepcopy(before['events'])
    for event in saving['events']:
        shifted = copy.deepcopy(event)
        shifted['at'] += before['seconds']
        expected_events.append(shifted)
    require(combined['events'] == expected_events and combined['seconds'] == before['seconds'] + saving['seconds'],
            'combined UI timeline differs')
    require(combined['usb_after_us'] == before['seconds'] * 1000000 + saving['usb_after_us'], 'USB time differs')
    argv = invocation['argv']
    actual_keys = [tuple(map(int, argv[i + 1:i + 5])) for i, arg in enumerate(argv) if arg == '--key-at-us']
    require(actual_keys == [tuple(k) for k in compile_plan(combined)], 'executed keys differ')
    returned = {0x1153b0a0: 0, 0x1153b0b0: 0, 0x1153b0bc: 0,
                0x1153b0cc: 0, 0x1153b0e8: 1, 0x1005be88: 1,
                0x1153b1dc: 1, 0x1153b1fc: 0, 0x10055abc: 1}
    aborts = [value for name, value in compat['symbols'].items() if name.startswith('pn34_abort_')]
    pcs = set(returned) | set(aborts) | {0x1049420c, 0x1005bbe0}
    counts = {w['pc']: w for w in result['summary']['pc_watches']}
    require(all(pc in counts and counts[pc]['hits'] == counts[pc]['records'] for pc in pcs), 'incomplete save watches')
    events = []
    with gzip.open(run / 'trace.jsonl.gz', 'rt') as stream:
        for line in stream:
            event = json.loads(line)
            if event.get('kind') == 'pc-watch' and event['pc'] in pcs:
                events.append(event)
    by_pc = {pc: [e for e in events if e['pc'] == pc] for pc in pcs}
    require(all(len(by_pc[pc]) == counts[pc]['records'] == (0 if pc in aborts else 1) for pc in pcs),
            'unexpected save/abort call count')
    require(all(by_pc[pc][0]['registers'][0] == value for pc, value in returned.items()), 'native save return differs')
    require(all(event['ttbr'] == 0xa4004000 for event in events), 'not native save context')
    document = run / 'download-si34python.tns'
    artifacts = {Path(p['path']).name: p for p in result['artifacts']}
    require(same_pin(pin(document), artifacts[document.name]), 'download artifact differs')
    require(document.stat().st_size == 1189 and document.read_bytes().startswith(b'*TIMLP0900'), 'unexpected exported file')
    memory = memory_inspect(run)
    require(all(pool['free_list_consistent'] for pool in memory['pools']), 'invalid native pool chain')
    report = dict(schema='si34-save-guard-native-new-file-observation/1',
        actual_native_save_and_USB_export_completed=True, native_save_APIs_are_host_stubs=False,
        result=pin(run / 'result.json'), invocation=pin(run / 'invocation.json'), runtime=runtime_pin,
        source_plans=[pin(root / name) for name in ('normal-python-open.json', 'normal-python-saved.json')],
        combined_plan=pin(root / 'normal-python-combined.json'),
        original_key_and_USB_cumulative_timeline_preserved=True,
        complete_selected_pc_observations=events, trace=pin(run / 'trace.jsonl.gz'),
        trace_pinned_by_original_run=False, native_archive_close_return=1,
        native_ferror_flush_close_returns=[0, 0, 0, 0], native_rename_return=0, upper_save_return=1,
        exported_document=pin(document), document_prefix_hex=document.read_bytes()[:16].hex(),
        all_seven_native_pool_chains_valid=True, resident=memory['resident'],
        pools=[dict(name=p['descriptor']['name'], free_payload_bytes=p['validated_total_free_payload'],
            largest_free_payload_bytes=p['validated_largest_free_payload']) for p in memory['pools']],
        guest_nanoseconds=result['summary']['guest_elapsed_ns'], guest_instructions=result['summary']['instructions'],
        host_wall_seconds=result['seconds'], peak_RSS_KiB=result['peak_RSS_KiB'],
        fresh_read_exact_bytes_verified=False, source_text_and_execution_UI_requires_separate_review=True,
        existing_target_overwrite_supported=False, default_enabled=False, full_save_functionality_completed=False,
        logical_backend_only=True, physical_or_power_loss_atomicity_proven=False, observer=pin(__file__))
    if fresh:
        fr = json.loads((fresh / 'result.json').read_text())
        fi = json.loads((fresh / 'invocation.json').read_text())
        require(fr['model_segment_accepted'] is True and not fr['resume_without_payload'], 'not an accepted fresh start')
        require(same_pin(pin(fresh / 'invocation.json'), fr['invocation']), 'fresh invocation differs')
        require(same_pin(fi['input_roles']['runtime'], runtime_pin), 'fresh runtime differs')
        require(same_pin(fi['input_roles']['volume'], artifacts['disk.img']), 'fresh start used different volume')
        boot = json.loads((root / 'fresh-entry/invocation.json').read_text())
        require(same_pin(fi['input_roles']['snapshot'], boot['input_roles']['snapshot']), 'fresh entry differs')
        readback = fresh / 'download-fresh-si34python.tns'
        expected = next(p for p in fr['artifacts'] if Path(p['path']).name == readback.name)
        require(same_pin(pin(readback), expected) and readback.read_bytes() == document.read_bytes(), 'fresh read differs')
        report['fresh_read_exact_bytes_verified'] = True
        report['fresh_read'] = dict(result=pin(fresh / 'result.json'), invocation=pin(fresh / 'invocation.json'),
            file=pin(readback), final_frame=pin(fresh / 'final.ppm'),
            guest_nanoseconds=fr['summary']['guest_elapsed_ns'], guest_instructions=fr['summary']['instructions'],
            host_wall_seconds=fr['seconds'], peak_RSS_KiB=fr['peak_RSS_KiB'])
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--run', type=Path, required=True)
    parser.add_argument('--fresh-run', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    report = inspect(args.run.resolve(strict=True), args.fresh_run)
    with args.output.open('x') as stream:
        json.dump(report, stream, indent=2)
        stream.write('\n')
    print(json.dumps(dict(output=str(args.output), native_new_file_export=True,
        fresh_read_exact_bytes=report['fresh_read_exact_bytes_verified'], full_save_functionality=False)))


if __name__ == '__main__':
    main()
