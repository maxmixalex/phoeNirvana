#!/usr/bin/env python3
"""Observe the separately qualified physical saveguard new-file workflow.

Native API return observations and bytes are checked here. Source/editor and
executed-result UI review remain separate; no hardware durability is inferred.
"""
import argparse
import gzip
import json
from pathlib import Path

from run_si2_ui_step import compile_plan
from si34_memory_pressure import inspect as memory_inspect
from verify_si2_runtime_state import pin, require, same_pin


def original_entry(invocation):
    """Follow verified physical pairs to the exact original fresh entry."""
    links = []
    seen = set()
    while invocation['resume_without_payload']:
        require(len(links) < 32, 'physical resume chain exceeds bounded observation')
        pair = invocation['verified_resume_pair']
        manifest = pair['manifest']
        require(manifest['sha256'] not in seen, 'physical resume chain cycles')
        seen.add(manifest['sha256'])
        require(same_pin(pin(manifest['path']), manifest), 'parent physical result changed')
        parent = json.loads(Path(manifest['path']).read_text())
        require(parent.get('model_segment_accepted') is True, 'parent physical segment not accepted')
        require(same_pin(pin(pair['invocation']['path']), pair['invocation']) and
                same_pin(pair['invocation'], parent['invocation']), 'parent invocation differs')
        previous = json.loads(Path(pair['invocation']['path']).read_text())
        require(previous['schema'] == invocation['schema'], 'parent backend differs')
        for name in ('binary', 'model_build', 'runtime', 'boot1', 'fixed_time'):
            left, right = invocation['input_roles'].get(name), previous['input_roles'].get(name)
            require(left is right is None or same_pin(left, right), 'parent build differs: ' + name)
        for name in ('snapshot', 'nand'):
            require(same_pin(invocation['input_roles'][name], parent['paired_state'][name]),
                    'parent physical pair differs: ' + name)
        links.append(dict(result=manifest, invocation=pair['invocation']))
        invocation = previous
    return invocation['input_roles']['snapshot'], links


def inspect(run, plan_path, document_name, fresh=None, fresh_document_name=None):
    result = json.loads((run / 'result.json').read_text())
    invocation = json.loads((run / 'invocation.json').read_text())
    require(result.get('schema') == 'si34-physical-resident-system-run/1', 'not physical runner')
    require(result.get('model_segment_accepted') is True, 'physical endpoint not accepted')
    require(result.get('physical_backend_verified') is True, 'physical backend not verified')
    require(result['physical_media']['passed'] is True, 'physical ownership proof failed')
    require(same_pin(pin(run / 'invocation.json'), result['invocation']), 'invocation changed')
    roles = invocation['input_roles']
    entry_snapshot, lineage = original_entry(invocation)
    runtime = json.loads(Path(roles['runtime']['path']).read_text())
    require(same_pin(pin(roles['runtime']['path']), roles['runtime']), 'runtime changed')
    require(runtime.get('physical_backend') is True and runtime['transaction_protocol'] == 1,
            'requires original physical protocol1')
    require(runtime['resident_reservation_kib'] == 1792 and runtime['cpu_instances'] == 1,
            'requires exact single CPU 1792 KiB candidate')
    compat = next(p for p in runtime['compatibility_patches'] if p.get('mode') == 'staged-no-replace-v1')
    require(same_pin(pin(compat['manifest']['path']), compat['manifest']), 'guard manifest changed')
    plan = json.loads(plan_path.read_text())
    argv = invocation['argv']
    actual_keys = [tuple(map(int, argv[i + 1:i + 5])) for i, arg in enumerate(argv) if arg == '--key-at-us']
    require(actual_keys == [tuple(e) for e in compile_plan(plan)], 'executed key timeline differs')
    require(argv[argv.index('--max-guest-us') + 1] == str(round(plan['seconds'] * 1000000)), 'duration differs')
    require(argv[argv.index('--usb-after-us') + 1] == str(plan['usb_after_us']), 'USB time differs')
    require(any(argv[i + 1:i + 3] == [remote, str(run / local)]
                for remote, local in plan['usb_get'] if local == document_name
                for i, arg in enumerate(argv) if arg == '--get-file'), 'USB file operation differs')
    returned = {0x1153b0a0: 0, 0x1153b0b0: 0, 0x1153b0bc: 0,
                0x1153b0cc: 0, 0x1153b0e8: 1, 0x1005be88: 1,
                0x1153b1dc: 1, 0x1153b1fc: 0, 0x10055abc: 1}
    aborts = {value for name, value in compat['symbols'].items() if name.startswith('pn34_abort_')}
    pcs = set(returned) | aborts | {0x1049420c, 0x1005bbe0}
    counts = {watch['pc']: watch for watch in result['summary']['pc_watches']}
    require(all(pc in counts and counts[pc]['hits'] == counts[pc]['records'] for pc in pcs),
            'selected save observations incomplete')
    trace = run / 'trace.jsonl.gz'
    events = []
    with gzip.open(trace, 'rt') as stream:
        for line in stream:
            event = json.loads(line)
            if event.get('kind') == 'pc-watch' and event['pc'] in pcs:
                events.append(event)
    by_pc = {pc: [event for event in events if event['pc'] == pc] for pc in pcs}
    require(all(len(by_pc[pc]) == counts[pc]['records'] == (0 if pc in aborts else 1) for pc in pcs),
            'unexpected native save or abort count')
    require(all(by_pc[pc][0]['registers'][0] == value for pc, value in returned.items()),
            'native save return differs')
    require(all(event['ttbr'] == 0xa4004000 for event in events), 'wrong native save address space')
    artifacts = {Path(item['path']).name: item for item in result['artifacts']}
    document = run / document_name
    require(same_pin(pin(document), artifacts[document_name]), 'download changed')
    require(document.stat().st_size > 210 and document.read_bytes().startswith(b'*TIMLP0900'),
            'missing native TNS document; format prefix alone is not semantic validation')
    memory = memory_inspect(run)
    require(len(memory['pools']) == 7 and all(pool['free_list_consistent'] for pool in memory['pools']),
            'invalid or missing native pool chain')
    report = dict(schema='si34-saveguard-physical-new-file-observation/1',
        actual_native_save_and_USB_export_completed=True, logical_acceptance_inherited=False,
        physical_backend=True, native_API_host_stubs=False, model_segment_accepted=True,
        runtime=roles['runtime'], result=pin(run / 'result.json'), invocation=pin(run / 'invocation.json'),
        plan=pin(plan_path), exact_executed_key_and_USB_timeline=True, source_media=roles['nand'],
        original_entry_snapshot=entry_snapshot, verified_physical_resume_lineage=lineage,
        fresh_payload_start=not result['resume_without_payload'], transaction_protocol=1,
        actual_completed_physical_mutations=result['physical_media']['mutation_completions'],
        after_media=result['materialized_media']['child'], physical_mutation_ownership_verified=True,
        selected_native_save_events=events, trace=pin(trace),
        trace_pinned_by_original_run=False, native_archive_close_return=1,
        native_ferror_flush_close_returns=[0, 0, 0, 0], native_rename_return=0, upper_save_return=1,
        exported_document=pin(document), all_seven_native_pool_chains_valid=True,
        resident=memory['resident'],
        pools=[dict(name=p['descriptor']['name'], free_payload_bytes=p['validated_total_free_payload'],
                    largest_free_payload_bytes=p['validated_largest_free_payload']) for p in memory['pools']],
        guest_nanoseconds=result['summary']['guest_elapsed_ns'], guest_instructions=result['summary']['instructions'],
        host_wall_seconds=result['seconds'], peak_RSS_KiB=result['peak_RSS_KiB'],
        fresh_read_exact_bytes_verified=False, source_and_executed_result_UI_requires_separate_review=True,
        existing_target_overwrite_supported=False, default_enabled=False, full_save_functionality_completed=False,
        hardware_execution=False, electrical_power_loss_atomicity_proven=False, observer=pin(__file__))
    if fresh:
        require(fresh_document_name is not None, 'fresh download filename required')
        fr = json.loads((fresh / 'result.json').read_text())
        fi = json.loads((fresh / 'invocation.json').read_text())
        require(fr.get('schema') == result['schema'] and fr.get('model_segment_accepted') is True,
                'fresh physical segment not accepted')
        require(fr.get('physical_backend_verified') is True and fr['physical_media']['passed'] is True,
                'fresh physical evidence failed')
        require(not fr['resume_without_payload'], 'fresh start cannot resume RAM')
        require(same_pin(pin(fresh / 'invocation.json'), fr['invocation']), 'fresh invocation changed')
        require(same_pin(fi['input_roles']['runtime'], roles['runtime']), 'fresh runtime differs')
        require(same_pin(fi['input_roles']['nand'], artifacts['media.after.raw']), 'fresh NAND differs')
        require(same_pin(fi['input_roles']['snapshot'], entry_snapshot), 'fresh original entry differs')
        readback = fresh / fresh_document_name
        expected = next(item for item in fr['artifacts'] if Path(item['path']).name == fresh_document_name)
        require(same_pin(pin(readback), expected) and readback.read_bytes() == document.read_bytes(),
                'fresh downloaded bytes differ')
        fm = memory_inspect(fresh)
        require(len(fm['pools']) == 7 and all(pool['free_list_consistent'] for pool in fm['pools']),
                'fresh native pool chain invalid or missing')
        report['fresh_read_exact_bytes_verified'] = True
        report['fresh_read'] = dict(result=pin(fresh / 'result.json'), invocation=pin(fresh / 'invocation.json'),
            file=pin(readback), final_frame=pin(fresh / 'final.ppm'), all_native_pool_chains_valid=True,
            guest_nanoseconds=fr['summary']['guest_elapsed_ns'], guest_instructions=fr['summary']['instructions'],
            host_wall_seconds=fr['seconds'], peak_RSS_KiB=fr['peak_RSS_KiB'])
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('run', 'plan', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--document', required=True)
    parser.add_argument('--fresh-run', type=Path)
    parser.add_argument('--fresh-document')
    args = parser.parse_args()
    report = inspect(args.run.resolve(strict=True), args.plan.resolve(strict=True), args.document,
                     args.fresh_run.resolve(strict=True) if args.fresh_run else None, args.fresh_document)
    with args.output.open('x') as stream:
        json.dump(report, stream, indent=2)
        stream.write('\n')
    print(json.dumps(dict(output=str(args.output), physical_new_file_export=True,
                         fresh_read_exact_bytes=report['fresh_read_exact_bytes_verified'])))


if __name__ == '__main__':
    main()
