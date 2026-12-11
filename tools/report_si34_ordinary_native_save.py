#!/usr/bin/env python3
"""Read accepted ordinary lifecycle save receipts without schema translation.

Input gates use the actual ordinary schema and every original input pin. The
existing native receipt, RX/hook, ABI and failure classifier helpers are reused.
No guest code runs, no result fields are synthesized, and no resume is granted.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct

from report_si34_native_save import (
    SnapshotMemory, START, MENU_START, LOG_SITE, SITE, load_module, load_return,
    read_ram, read_sram, check, pin, elf_layout, parse_receipt, parse_extra_receipts,
    native_state, fields, read_watches, classify, resource_observations,
)


def checked_pin(row):
    check(isinstance(row, dict) and set(row) == {'path', 'bytes', 'sha256'}, 'exact input pin shape required')
    check(pin(row['path']) == row, 'input bytes changed: '+row['path'])
    return Path(row['path'])


def ordinary_gate(result):
    check(result.get('schema') == 'si34-ordinary-lifecycle-segment/1', 'real ordinary schema required')
    for key in ('accepted', 'clean', 'input_bytes_unchanged', 'media_unchanged_during_guest',
                'NAND_audit_complete', 'ordered'):
        check(result.get(key) is True, 'ordinary gate failed: '+key)
    check(type(result.get('returncode')) is int and result['returncode'] == 0 and result.get('forced_stop') is None and
          result.get('physical_execution') is False, 'clean ordinary process required')
    check(isinstance(result.get('paired_state'), dict) and
          set(result['paired_state']) == {'snapshot', 'media'}, 'real paired snapshot/media required')
    check(result.get('commits') == result.get('mutation_intents') and
          type(result.get('commits')) is int and result['commits'] >= 0, 'ordinary NAND commit count mismatch')


def compact_gate(result):
    check(result.get('schema') == 'si34-compact-ordinary-lifecycle-segment/1', 'real compact ordinary schema required')
    for key in ('accepted', 'clean', 'input_bytes_unchanged', 'media_unchanged_during_guest',
                'NAND_audit_complete', 'ordered', 'usb_complete'):
        check(result.get(key) is True, 'compact ordinary gate failed: '+key)
    check(type(result.get('returncode')) is int and result['returncode'] == 0 and result.get('forced_stop') is None and
          result.get('physical_execution') is False, 'clean compact ordinary process required')
    check(isinstance(result.get('paired_state'), dict) and set(result['paired_state']) ==
          {'snapshot', 'media_base', 'media_delta', 'reconstructed_media', 'snapshot_verification'},
          'real compact paired snapshot/base/delta required')
    check(result.get('raw_NAND_created') is False and isinstance(result.get('cumulative_overlay'), dict) and
          set(result['cumulative_overlay']) == {'bytes', 'sha256', 'dirty_blocks', 'every_materialized_byte_compared'},
          'compact cumulative overlay required')
    check(result.get('commits') == result.get('mutation_intents') and
          type(result.get('commits')) is int and result['commits'] >= 0, 'compact NAND commit count mismatch')


def report(runtime_path, result_path, *, layout_compiler=None, compact_base=None):
    result_pin, runtime_pin = pin(result_path), pin(runtime_path)
    result = json.loads(result_path.read_text())
    power_endpoint = result.get('schema') == 'si34-wfi-stock-segment/1'
    compact_endpoint = result.get('schema') == 'si34-compact-ordinary-lifecycle-segment/1'
    compact_proof = None
    if compact_endpoint:
        from si34_compact_pair import read_compact_ram
        compact_gate(result)
        check(compact_base is not None, 'compact observation requires explicit cold base')
        ram, snapshot_metadata = read_compact_ram(result_path, compact_base)
        compact_proof = snapshot_metadata['pair']
        check(result['cumulative_overlay'] == compact_proof['overlay'] and
              result['paired_state']['snapshot_verification'] == compact_proof['snapshot_verification'],
              'recorded compact overlay/snapshot proof differs from actual bytes')
        checked_inputs = list(result['inputs'].values())
        for row in checked_inputs:
            checked_pin(row)
        plan_path = checked_pin(result['plan'])
        plan_pin = pin(plan_path)
        plan = json.loads(plan_path.read_text())
        checked_pin(plan['runner'])
        accepted = result['accepted']
    elif power_endpoint:
        from read_si34_power_endpoint import read_endpoint
        ram, sram, snapshot_metadata = read_endpoint(result_path)
        checked_inputs = snapshot_metadata['verified_current_inputs']
        plan_path = checked_pin(result['plan'])
        plan_pin = pin(plan_path)
        accepted = None  # This source schema does not have an accepted field.
    else:
        ordinary_gate(result)
        accepted = result['accepted']
        checked_inputs = list(result['inputs'].values())
        for row in checked_inputs:
            checked_pin(row)
        plan_path = checked_pin(result['plan'])
        plan_pin = pin(plan_path)
        plan = json.loads(plan_path.read_text())
        check(plan.get('schema') == 'si34-ordinary-lifecycle-plan/1' and
              plan.get('inputs') == result['inputs'], 'ordinary plan/input identity differs')
        check(all(plan.get(k) is False for k in ('physical_execution', 'snapshot_modified', 'RAM_or_register_injection')),
              'ordinary plan intervention forbidden')
        checked_pin(plan['runner'])
        checked_pin(plan['executed_source'])
        check(all(plan['runner'][k] == plan['executed_source'][k] for k in ('bytes', 'sha256')),
              'executed runner source differs')
    runtime = json.loads(runtime_path.read_text())
    matches = [x for x in runtime['native_modules'] if x['id'] == 'native-save-publication-cm24-v1']
    check(len(matches) == 1, 'one bound native save module required')
    module_path = checked_pin(matches[0]['manifest'])
    module_pin = pin(module_path)
    module, pages, symbols = load_module(module_path)
    menu, menu_pages, menu_symbols = load_return(module['return_module']['path'])
    snapshot = result['paired_state']['snapshot']
    if compact_endpoint:
        nand = dict(base=compact_proof['base'], delta=compact_proof['delta'],
                    logical_media=compact_proof['logical_media'], raw_NAND_created=False)
        nand_pins = [nand['base'], nand['delta']]
        sram = read_sram(snapshot['path'])
    else:
        nand = result['paired_state']['media']
        nand_pins = [nand]
    check(pin(snapshot['path']) == snapshot, 'paired snapshot pin differs')
    for row in nand_pins:
        checked_pin(row)
    if not power_endpoint and not compact_endpoint:
        ram, snapshot_metadata = read_ram(snapshot['path'], result['summary'])
        sram = read_sram(snapshot['path'])
    memory = SnapshotMemory(ram, result['summary']['ttbr'], sram)
    verified = []
    for label, manifest, data, base in (('save', module, pages, START), ('shared-menu-log-sync', menu, menu_pages, MENU_START)):
        for load in manifest['loads']:
            if load['flags'] == 5:
                address, size = load['address'], load['bytes']
                actual = memory.physical(address, size)
                check(actual == data[address-base:address-base+size], label+' executable bytes differ')
                verified.append(dict(module=label, address=address, bytes=size, sha256=hashlib.sha256(actual).hexdigest()))
    hooks = list(module['patches']) + [dict(address=site, after=struct.pack('<II', 0xe51ff004, menu_symbols[name]).hex(), reason=name)
        for site, name in ((LOG_SITE, 'pnlog_cm24_close_stream'), (SITE, 'pnret_cm24_settings'))]
    for hook in hooks:
        expected = bytes.fromhex(hook['after'])
        check(memory.physical(hook['address'], len(expected)) == expected, 'native hook differs at '+hex(hook['address']))
    wait_code = []
    original = Path(module['original']['path']).read_bytes()
    for lo, hi in ((0x103a7aac, 0x103a7b78), (0x1042a014, 0x1042a21c),
                   (0x1042c090, 0x1042c108), (0x104e9400, 0x104e96a4)):
        actual = memory.physical(lo, hi-lo)
        check(actual == original[lo-0x10000000:hi-0x10000000], 'native wait/context layout instructions differ')
        wait_code.append(dict(address=lo, bytes=hi-lo, sha256=hashlib.sha256(actual).hexdigest()))
    retry_code=[]
    for guard in module.get('retry_cleanup_original_ranges',[]):
        actual=memory.physical(guard['address'],guard['bytes'])
        check(hashlib.sha256(actual).hexdigest()==guard['sha256'],'native retry cleanup prerequisite differs')
        retry_code.append(guard)
    layout = elf_layout(module, symbols, layout_compiler=layout_compiler)
    address = symbols['pnsp_cm24']
    parsed = parse_receipt(memory, address)
    extra = parse_extra_receipts(memory, symbols, layout)
    native = native_state(memory, parsed['receipt'], parsed['lease'])
    closes = fields(memory, menu_symbols['pnlog_cm24_closes'], '<2I2i', 'calls sticky_error flush_status close_status')
    trace = result_path.parent/'trace.jsonl.gz'
    if not trace.exists():
        trace = result_path.parent/'trace.jsonl'
    trace_pin = pin(trace)
    watches = read_watches(trace, result['summary'], symbols, menu_symbols)
    classification = classify(parsed, result['summary'], layout, extra)
    released_outcome = classification['completed_save_receipt'] or classification['retryable_failure_receipt']
    queue = extra.get('namespace_queue')
    if queue is not None and released_outcome:
        baseline = all(queue[k] == 0 for k in ('active', 'owner', 'lease', 'vfs_mask', 'list_mutex', 'list_depth', 'fault'))
        baseline = baseline and all(queue['vfs_depth'+str(i)] == 0 for i in range(8)) and queue['physical_obtains'] == queue['physical_releases']
        if not baseline:
            classification['outcome'] = ('inconsistent-retry-cleanup-receipt' if classification['retryable_failure_receipt']
                                         else 'inconsistent-completion-receipt')
            classification['completed_save_receipt'] = False
            classification['retryable_failure_receipt'] = False
            classification['consistency_issues'].append('native queue outer locks or fault were not cleared')
    temporary = extra.get('temporary_owner')
    if temporary is not None and released_outcome:
        clean = (temporary['active'] == 0 and temporary['phase'] == 5 and temporary['descriptor'] == -1 and
                 temporary['close_calls'] == 1 and temporary['close_status'] == 0 and temporary['result'] == 0 and
                 temporary['identity_failures'] == 0 and extra['staging_telemetry']['reservation_released'] == 1)
        if not clean:
            classification['outcome'] = ('inconsistent-retry-cleanup-receipt' if parsed['receipt']['stage'] == 9
                                         else 'inconsistent-completion-receipt')
            classification['completed_save_receipt'] = False
            classification['retryable_failure_receipt'] = False
            classification['consistency_issues'].append('temporary descriptor ownership or close was not fully discharged')
    if classification['retryable_failure_receipt'] and native['document'].get('modified') != parsed['receipt']['previous_modified']:
        classification['outcome'] = 'inconsistent-retry-cleanup-receipt'
        classification['retryable_failure_receipt'] = False
        classification['consistency_issues'].append('live document dirty value differs from the restored failure value')
    check(pin(result_path) == result_pin and pin(module_path) == module_pin and pin(snapshot['path']) == snapshot and
          pin(trace) == trace_pin, 'observation input changed during inspection')
    for row in nand_pins:
        checked_pin(row)
    for row in checked_inputs:
        checked_pin(row)
    check(pin(runtime_path) == runtime_pin and pin(result['plan']['path']) == plan_pin, 'ordinary provenance changed')
    return dict(schema=('si34-pn0306-native-save-observation/1' if power_endpoint else
                        'si34-compact-ordinary-native-save-observation/1' if compact_endpoint else
                        'si34-ordinary-native-save-observation/1'),
        **classification, result=result_pin,
        module=module_pin, shared_module=module['return_module'], snapshot=snapshot, NAND=nand, trace=trace_pin,
        summary={k: result['summary'][k] for k in ('stop_reason', 'pc', 'registers', 'cpsr', 'control', 'ttbr')},
        receipt_address=address, receipt_layout=layout, **parsed, **extra, closes=closes,
        close_record_address=menu_symbols['pnlog_cm24_closes'], native=native, pc_watches=watches,
        resource_observations=resource_observations(parsed, native, closes, result['summary'], extra.get('namespace_queue')),
        verified_RX=verified, verified_hooks=hooks, verified_wait_layout_code=wait_code,
        verified_retry_cleanup_code=retry_code, snapshot_metadata=snapshot_metadata,
        NAND_commits=result['commits'], actual_module_RX_and_hooks_verified=True,
        ordinary_segment_accepted=accepted, failed_run_readonly_diagnostic=False,
        ordinary_power_segment_clean=result['clean'] if power_endpoint else None,
        failed_run_acceptance_changed=False, execution_resume_permitted=False,
        ordinary_run_status={k: result.get(k) for k in ('accepted', 'clean', 'returncode', 'forced_stop', 'usb_complete',
            'input_bytes_unchanged', 'media_unchanged_during_guest', 'NAND_audit_complete', 'ordered')},
        USB_endpoint={k: result['summary'].get(k) for k in ('usb_actions', 'usb_host', 'usb_protocol', 'os_transfer_progress')},
        guest_PC_register_memory_injected=False,
        input_files_unchanged=True, whole_OS_namespace_qualification=False,
        crash_or_powerloss_consistency_proved=False, native_restart_observed=False,
        completed_exit=False, physical_execution=False, tool=pin(__file__),
        runtime=runtime_pin, ordinary_plan=plan_pin, original_input_pins_checked=checked_inputs,
        compact_pair_verification=compact_proof,
        source_schema_verified=result['schema'], source_result_not_transformed=True,
        parser_classifier_source=pin(Path(__file__).with_name('report_si34_native_save.py')))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('runtime', 'result', 'output'):
        parser.add_argument('--'+name, type=Path, required=True)
    parser.add_argument('--layout-compiler', type=Path,
        help='explicit independent ARM layout compiler; original module/compiler identity is retained and runtime is not rebuilt')
    parser.add_argument('--compact-base', type=Path,
        help='exact cold NAND for an actual compact ordinary result; no raw NAND is created')
    args = parser.parse_args()
    compiler = args.layout_compiler.resolve(strict=True) if args.layout_compiler else None
    base = args.compact_base.resolve(strict=True) if args.compact_base else None
    result = report(args.runtime.resolve(strict=True), args.result.resolve(strict=True), layout_compiler=compiler,
                    compact_base=base)
    with args.output.open('x') as stream:
        json.dump(result, stream, indent=2)
        stream.write('\n')
    print(json.dumps(dict(report=pin(args.output), outcome=result['outcome'],
        attempt=result['receipt']['attempt'], stage=result['receipt']['stage'], result=result['receipt']['result'])))


if __name__ == '__main__':
    main()
