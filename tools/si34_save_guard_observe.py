#!/usr/bin/env python3
"""Observe the exact staged-save pressure replay, without claiming UI success."""
import argparse
import gzip
import json
from pathlib import Path

from si34_memory_pressure import inspect as memory_inspect
from verify_si2_runtime_state import pin, require, same_pin


def inspect(directory, original_plan, fresh=None):
    stages = ('fresh-entry', 'browse', 'open', 'shell', 'failure-sequence')
    reports = []
    runtime_pin = None
    for stage in stages:
        run = directory / stage
        result = json.loads((run / 'result.json').read_text())
        invocation = json.loads((run / 'invocation.json').read_text())
        require(result['model_segment_accepted'] is True, 'unaccepted stage: ' + stage)
        require(same_pin(pin(run / 'invocation.json'), result['invocation']), 'invocation differs')
        current = invocation['input_roles']['runtime']
        if runtime_pin is None:
            runtime_pin = current
        require(same_pin(current, runtime_pin), 'mixed runtime chain')
        reports.append(dict(stage=stage, result=pin(run / 'result.json'),
            invocation=pin(run / 'invocation.json'),
            guest_nanoseconds=result['summary']['guest_elapsed_ns'],
            guest_instructions=result['summary']['instructions'],
            host_wall_seconds=result['seconds'], peak_RSS_KiB=result['peak_RSS_KiB']))
    require(same_pin(pin(runtime_pin['path']), runtime_pin), 'runtime changed')
    runtime = json.loads(Path(runtime_pin['path']).read_text())
    require(runtime['reserved_end'] - runtime['reserved_start'] == 2 << 20,
            'this pressure comparison requires the original 2 MiB reservation')
    compat = next(p for p in runtime['compatibility_patches'] if p.get('mode') == 'staged-no-replace-v1')
    require(same_pin(pin(compat['manifest']['path']), compat['manifest']), 'compat manifest differs')
    old = json.loads(original_plan.read_text())
    plan_path = directory / 'failure-sequence.json'
    new = json.loads(plan_path.read_text())
    comparison_keys = sorted((set(old) | set(new)) - {'watch_pc'})
    require(all(old.get(k) == new.get(k) for k in comparison_keys), 'pressure inputs changed')

    run = directory / 'failure-sequence'
    result = json.loads((run / 'result.json').read_text())
    watched = {p['pc']: p for p in result['summary']['pc_watches']}
    symbols = compat['symbols']
    selected = (0x1005bbe0, 0x1005bb40, 0x1005bd28, 0x1005bde0,
                0x1005be88, 0x10055abc, 0x10028cf0, 0x104948cc, 0x1049420c,
                symbols['pn34_save_guard'], symbols['pn34_abort_deflate'],
                symbols['pn34_abort_serializer'], symbols['pn34_abort_archive'])
    require(all(pc in watched and watched[pc]['hits'] == watched[pc]['records']
                for pc in selected), 'critical watch set is incomplete')
    events = []
    with gzip.open(run / 'trace.jsonl.gz', 'rt') as f:
        for line in f:
            event = json.loads(line)
            if event.get('kind') == 'pc-watch' and event['pc'] in selected:
                events.append(event)
    by_pc = {pc: [e for e in events if e['pc'] == pc] for pc in selected}
    require(all(len(by_pc[pc]) == watched[pc]['records'] for pc in selected), 'trace count differs')
    for pc in selected:
        require(len(by_pc[pc]) == (0 if pc in (0x1005bde0, 0x1049420c) else 1),
                'unexpected call count at ' + hex(pc))
    expected = {0x1005bb40: 0xfffffffc, 0x1005bd28: 0, 0x1005be88: 0,
                0x10055abc: 0, 0x10028cf0: 0}
    require(all(by_pc[pc][0]['registers'][0] == value for pc, value in expected.items()),
            'not the observed deflate failure propagation')
    require(all(e['ttbr'] == 0xa4004000 for e in events), 'non-native save context')
    memory = memory_inspect(run)
    require(all(p['free_list_consistent'] for p in memory['pools']), 'invalid allocator chain')
    require(memory['resident']['tail_changed_bytes'] == 0, 'resident tail changed')
    download = run / new['usb_get'][0][1]
    require(download.stat().st_size == 0, 'failed USB save unexpectedly returned document data')
    artifacts = {Path(a['path']).name: a for a in result['artifacts']}
    for name in ('disk.img', 'final.snp', 'final.ppm'):
        require(same_pin(pin(run / name), artifacts[name]), 'endpoint differs: ' + name)
    report = dict(schema='si34-native-staged-save-pressure-observation/1',
        actual_native_execution=True, native_save_APIs_are_host_stubs=False,
        chain=reports, runtime=runtime_pin, compatibility=compat,
        original_plan=pin(original_plan), replay_plan=pin(plan_path),
        identical_pressure_inputs_except_passive_watch_addresses=True,
        complete_selected_pc_observations=events,
        native_deflate_return_signed=-4, original_wrapper_return=0,
        native_document_writer_return=0, upper_save_return=0, USB_save_return=0,
        native_content_write_reached=False, native_rename_reached=False,
        failed_USB_download=pin(download),
        all_seven_pool_chains_valid=True,
        pools=[dict(name=p['descriptor']['name'],
                    free_payload_bytes=p['validated_total_free_payload'],
                    largest_free_payload_bytes=p['validated_largest_free_payload'])
               for p in memory['pools']],
        resident=memory['resident'], media=pin(run / 'disk.img'), snapshot=pin(run / 'final.snp'),
        final_frame=pin(run / 'final.ppm'), trace=pin(run / 'trace.jsonl.gz'),
        trace_pinned_by_original_run=False,
        explicit_new_save_error_UI_attribution_proven=False,
        final_UI_review='Low Memory overlay over prior Invalid name dialog; no fresh save-specific UI claim.',
        old_document_preservation_proven=False, normal_new_file_creation_proven=False,
        existing_target_replacement_supported=False, default_enabled=False,
        physical_or_power_loss_atomicity_proven=False, full_save_functionality_completed=False,
        observer=pin(__file__))
    if fresh:
        fresh_result = json.loads((fresh / 'result.json').read_text())
        invocation = json.loads((fresh / 'invocation.json').read_text())
        require(fresh_result['model_segment_accepted'] is True, 'fresh read not accepted')
        require(not fresh_result['resume_without_payload'], 'fresh read unexpectedly resumed')
        require(same_pin(pin(fresh / 'invocation.json'), fresh_result['invocation']), 'fresh invocation differs')
        require(same_pin(invocation['input_roles']['runtime'], runtime_pin), 'fresh runtime differs')
        require(same_pin(invocation['input_roles']['volume'], report['media']), 'fresh read used different media')
        initial_invocation = json.loads((directory / 'fresh-entry' / 'invocation.json').read_text())
        require(same_pin(invocation['input_roles']['snapshot'], initial_invocation['input_roles']['snapshot']),
                'fresh read used a different boot-entry snapshot')
        baseline = directory / 'fresh-entry' / 'download-si34persist.tns'
        preserved = fresh / 'download-preserved-si34persist.tns'
        for path, endpoint in ((baseline, directory / 'fresh-entry'), (preserved, fresh)):
            recorded = json.loads((endpoint / 'result.json').read_text())
            expected_pin = next(p for p in recorded['artifacts'] if Path(p['path']).name == path.name)
            require(same_pin(pin(path), expected_pin), 'USB artifact differs from recorded endpoint')
        require(preserved.read_bytes() == baseline.read_bytes() and preserved.stat().st_size == 1307,
                'fresh read differs from original 1307-byte document')
        report['old_document_preservation_proven'] = True
        report['fresh_OS_read'] = dict(result=pin(fresh / 'result.json'),
            invocation=pin(fresh / 'invocation.json'), baseline=pin(baseline), preserved=pin(preserved),
            exact_bytes_equal=True, final_frame=pin(fresh / 'final.ppm'),
            final_UI_review='Home screen: timed browsing did not open a document after the added USB read.',
            opened_UI_content_requires_separate_visual_review=True)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--chain', type=Path, required=True)
    parser.add_argument('--original-plan', type=Path, required=True)
    parser.add_argument('--fresh-read', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    report = inspect(args.chain.resolve(strict=True), args.original_plan.resolve(strict=True), args.fresh_read)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open('x') as f:
        json.dump(report, f, indent=2)
        f.write('\n')
    print(json.dumps(dict(output=str(args.output), all_pool_chains_valid=True,
        old_document_preservation_proven=report['old_document_preservation_proven'],
        full_save_functionality_completed=False)))


if __name__ == '__main__':
    main()
