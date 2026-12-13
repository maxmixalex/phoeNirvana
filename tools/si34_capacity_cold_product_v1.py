#!/usr/bin/env python3
"""Fixed 6c product upload after a verified seed NAND and a real stock cold boot.

This is a new contract, not a v4/v5 result conversion. It accepts only a v1 cold
parent or that cold parent's single ordinary v3 VBUS attach. Product identities,
three full readbacks and the 12B/120s/600s budget come from the unchanged v5
product contract. Successful output qualifies only NAND for another cold Boot1;
it never authorizes snapshot continuation or implements a UI runner.
"""
import argparse
import json
from pathlib import Path

import read_si34_capacity_geometry_v1 as geometry
from read_si34_capacity_geometry_v1 import require, pin, checked

REQUEST_SCHEMA = 'si34-fixed-product-after-cold-request/1'
PLAN_SCHEMA = 'si34-fixed-product-after-cold-plan/1'
RESULT_SCHEMA = 'si34-fixed-product-after-cold-segment/1'
READ_SCHEMA = 'si34-fixed-product-after-cold-read/1'
RUNNER_SHA = '6d4d3be80f9331cc425f596019af0ef6dfa2a127ccebf6ab948245b3c756eb17'
SOURCES = dict(geometry.ORIGINAL_SOURCES, **{
    'read_si34_capacity_geometry_v1.py': '9d66b6b45053192887e53e14666b50b2029ca54e0c4c575968cd8bc6879656a7',
    'run_si34_wfi_stock.py': 'a2f05b910a778c5b8df9b10182b3ab715dce0a38c895982872c3be3232e20161',
    'run_si34_wfi_stock_v3.py': '89fbea97ff0f897befeab1911bd628005839cc75c95b24d8ee21a636afa3cca9',
    'run_si34_wfi_stock_v5.py': '533b2270edbd621de1a88b86773d885baf0a640009d5d0f499d0dd842fd2e924',
})
WATCHES = (0, 0x11800000, 0x10000000, 0x10001f5c, 0xa4009850,
    0x10587d50, 0x10056268, 0x100b5414, 0x100b3114, 0x100b58f8,
    0xa400985c, 0xa400987c, 0xa40098f8, 0xa4009a0c, 0xa4009a60,
    0xa4009714, 0xa40097f8, 0xa400984c, 0xa4009858, 0xa4009878, 0xa40098f4,
    0x10107584, 0x10107218, 0x10107188, 0x10104ba8, 0x10002158,
    0x101072e4, 0x101078a8, 0x1000252c, 0x10002400, 0x10107a2c,
    0x10040454, 0x10002480, 0x100024a0, 0x1010723c, 0x10107250)
ATTACH_US, ATTACH_SECONDS, ATTACH_WALL_SECONDS = 500000, 2, 60


def read_json(path):
    return json.loads(Path(path).read_text())


def verify_sources():
    sources = {name: pin(Path(__file__).with_name(name)) for name in SOURCES}
    require(all(row['sha256'] == SOURCES[name] for name, row in sources.items()),
            'original or geometry source changed')
    runner = pin(Path(__file__).with_name('run_si34_capacity_cold_product_v1.py'))
    require(runner['sha256'] == RUNNER_SHA, 'reviewed cold-product runner changed')
    return dict(original=sources, contract=pin(__file__), runner=runner)


def native_ready(summary):
    require(summary.get('usb_protocol') == 'navnet' and summary.get('usb_actions') == [] and
            summary.get('usb_host_packet_queue') == 0 and summary.get('usb_host') ==
            dict(connected=False, state=0, sending=False, pending_actions=0),
            'native USB host must be quiescent before the fixed upload')
    modes = summary.get('usbmode')
    require(type(modes) is list and len(modes) == 2 and
            modes[0].get('base') == 0xb0000000 and modes[0].get('known') is True and
            type(modes[0].get('value')) is int and modes[0]['value'] & 3 == 2 and
            modes[1] == dict(base=0xb4000000, value=0, known=True), 'known native device mode required')
    controllers = summary.get('usb_pmu', {}).get('controllers', [])
    require(len(controllers) == 2 and controllers[0].get('base') == 0xb0000000 and
            controllers[0].get('missing_mask') == 0 and all(controllers[0].get(k) is True for k in
            ('power_requested', 'ready', 'core_enabled', 'bus_enabled')), 'USB device gates are not ready')
    otg = summary.get('usb_device', {}).get('otg_status')
    require(type(otg) is int and otg & 0x1f00 == 0x0f00, 'actual parent VBUS is not present')


def argv_for(inputs, output, seconds, wall, instructions, *, cold=False, attach=False, contract=None):
    output = Path(output)
    argv = [inputs['binary']['path'], '--model', 'cm-cas', '--cm-identity-profile', 'observed-cm-cas-20261205',
        '--max-guest-us', str(seconds * 1000000), '--max-instructions', str(instructions),
        '--max-wall-seconds', str(wall), '--no-instruction-tail', '--trace-limit', '0',
        '--io-trace-limit', '0', '--watch-pc-limit', '1', '--stop-on-bad', '--stop-on-fault',
        '--trace', str(output / 'trace.jsonl'), '--summary', str(output / 'summary.json'),
        '--frame', str(output / 'frame.ppm'), '--snapshot-out', str(output / 'final.snp')]
    if cold:
        argv += ['--boot1', inputs['boot1']['path'], '--flash', str(output / 'media.raw'), '--entry', '0']
    else:
        argv += ['--usb-protocol', 'native', '--snapshot-in', inputs['snapshot']['path']]
    for pc in WATCHES:
        argv += ['--watch-pc', hex(pc)]
    if attach:
        argv += ['--usb-vbus-at-us', str(ATTACH_US), '1']
    if contract is not None:
        argv += ['--usb-after-us', '500000', '--stop-after-usb']
        for item in contract['send']:
            argv += ['--send-file', item['local'], item['remote']]
        for item in contract['get']:
            argv += ['--get-file', item['remote'], str(output / item['name'])]
    return argv


def _argument(argv, name):
    require(argv.count(name) == 1 and argv.index(name) + 1 < len(argv), 'one actual argument required: ' + name)
    return argv[argv.index(name) + 1]


def environment_for(inputs, output):
    output = Path(output)
    return dict(PN_HISTORY_SPARSE_FLAGS='1', PN_NAND_READONLY='1',
        PN_AUDIT_SNAPSHOT_FLASH=str(output / 'media.raw'), PN_AUDIT_SNAPSHOT_BOOT1=inputs['boot1']['path'],
        PN_NAND_AUDIT=str(output / 'nand.jsonl'), PN_NAND_AUDIT_MAX_SITES='65536',
        PN_NAND_DELTA=str(output / 'final.delta'), LD_PRELOAD=inputs['fixed_time']['path'])


def cold_policy(cold, plan, origin):
    require(cold.get('schema') == 'si34-wfi-stock-segment/1' and plan.get('cold_boot1') is True and
            plan.get('CPU_only_reset') is None and not {'parent', 'snapshot'} & set(cold['inputs']) and
            plan.get('ordinary_USB_actions') is None and all(plan.get(k) == [] for k in
            ('ordinary_key_events', 'ordinary_touch_events', 'ordinary_VBUS_events')),
            'one real v1 cold Boot1 without interaction or CPU reset required')
    require(cold['inputs']['nand'] == origin['qualified_NAND'] and all(cold['inputs'][k] ==
            origin['original_input_pins'][k] for k in ('binary', 'boot1', 'fixed_time')),
            'cold Boot1 does not consume the geometry-qualified NAND/model/Boot1/time')
    argv = plan['argv']
    microseconds, wall = int(_argument(argv, '--max-guest-us')), int(_argument(argv, '--max-wall-seconds'))
    require(microseconds % 1000000 == 0 and 1 <= microseconds // 1000000 <= 120 and 1 <= wall <= 600,
            'original bounded cold execution required')
    expected = argv_for(cold['inputs'], Path(cold['plan']['path']).parent,
                        microseconds // 1000000, wall, 8000000000, cold=True)
    require(argv == expected, 'cold argv contains an unreviewed action, override or entry')
    require(plan.get('environment') == environment_for(cold['inputs'], Path(cold['plan']['path']).parent),
            'cold environment contains an override or different NAND/Boot1/clock path')


def attach_policy(parent, plan, cold_pin, cold):
    require(parent.get('schema') == 'si34-wfi-stock-segment/3' and
            parent['inputs'].get('parent') == cold_pin and
            parent['inputs'].get('snapshot') == cold['paired_state']['snapshot'] and
            parent['inputs']['nand'] == cold['paired_state']['media'],
            'attach must directly follow this exact v1 cold snapshot/media')
    require(plan.get('cold_boot1') is False and plan.get('CPU_only_reset') is None and
            plan.get('ordinary_USB_actions') is None and plan.get('USB_contract') is None and
            plan.get('host_usb_protocol') == parent.get('host_usb_protocol') == 'native' and
            plan.get('ordinary_VBUS_events') == [[ATTACH_US, 1]] and
            all(plan.get(k) == [] for k in ('ordinary_key_events', 'ordinary_touch_events')),
            'only the single ordinary native VBUS attach is admitted')
    require(all(parent['inputs'][k] == cold['inputs'][k] for k in ('binary', 'boot1', 'fixed_time')),
            'attach changes model/Boot1/time')
    require(plan['argv'] == argv_for(parent['inputs'], Path(parent['plan']['path']).parent,
            ATTACH_SECONDS, ATTACH_WALL_SECONDS, 8000000000, attach=True),
            'attach argv differs from the exact two-second ordinary input')
    require(plan.get('environment') == environment_for(parent['inputs'], Path(parent['plan']['path']).parent),
            'attach environment contains an override or different NAND/Boot1/clock path')
    summary = parent['summary']
    events = summary.get('usb_vbus_events')
    require(summary.get('stop_reason') == 'guest-time-limit' and
            summary.get('usb_vbus_profile') == 'cm-b-device-vbus/1' and
            summary.get('usb_vbus_events_complete') is True and type(events) is list and len(events) == 1,
            'one complete actual VBUS receipt required')
    event = events[0]
    require(event.get('requested_ns') == ATTACH_US * 1000 and event.get('attempted') is True and
            event.get('present') is True and event.get('controller') == 0 and
            event.get('known_modes') == 3 and type(event.get('mode')) is int and event['mode'] & 3 == 2 and
            event.get('missing_gates') == 0 and type(event.get('status')) is int and event['status'] in (0, 1) and
            type(event.get('applied_ns')) is int and
            ATTACH_US * 1000 <= event['applied_ns'] <= ATTACH_US * 1000 + 10000000 and
            event.get('guest_state_directly_written') is False,
            'VBUS was rejected, incomplete, mistimed or applied through a different route')


def media_integrity(result):
    """Add every-block reconstruction and per-mutation checks to the old reader."""
    from si34_fixed_seed_usb import scan_nand_audit
    source, media = checked(result['inputs']['nand']), checked(result['paired_state']['media'])
    materialized = result['materialized_media']
    delta = checked(materialized['delta'])
    require(materialized['after'] == result['paired_state']['media'] and
            materialized['applied_only_after_guest_terminated'] is True and
            materialized['before']['path'] == str(media) and
            all(materialized['before'][k] == result['inputs']['nand'][k] for k in ('bytes', 'sha256')),
            'exact input/derived materialization required')
    for path in (source, media):
        require(path.stat().st_size == geometry.NAND_BYTES and not path.stat().st_mode & 0o222,
                'immutable CM NAND extent required')
    with source.open('rb') as before, media.open('rb') as after, delta.open('rb') as data:
        proof = geometry.compare_media(before, after, geometry.delta_blocks(data))
    require(proof['dirty_blocks'] == materialized['completed_exported_blocks'] and
            proof['source_sha256'] == result['inputs']['nand']['sha256'] and
            proof['media_sha256'] == result['paired_state']['media']['sha256'] and
            proof['protected_sha256'] == geometry.PROTECTED_SHA, 'NAND/delta/protected prefix identity differs')
    audit = Path(result['plan']['path']).parent / 'nand.jsonl'
    scanned = scan_nand_audit(audit, 256 << 20)
    pairs = geometry.protected_audit(audit, proof['dirty_blocks'])
    require(scanned['complete'] and pairs['commits'] == result['commits'] == result['mutation_intents'],
            'complete exact NAND mutation/export evidence required')
    for row in (result['inputs']['nand'], result['paired_state']['media'], materialized['delta'], scanned['source']):
        checked(row)
    return dict(proof, audit=scanned['source'], mutation_pairs=pairs)


def origin_product(receipt_pin, product):
    verify_sources()
    recorded = read_json(checked(receipt_pin))
    require(recorded.get('schema') == geometry.SCHEMA, 'actual geometry receipt required')
    origin_path = checked(recorded['result'])
    observed = geometry.read_endpoint(origin_path)
    require(recorded == observed and observed['cold_boot1_NAND_input_qualified'] is True and
            observed['execution_resume_permitted'] is False, 'geometry receipt does not reproduce exactly')
    source = read_json(origin_path)
    require(source['schema'] == 'si34-wfi-stock-segment/4' and
            source['seed_transfer']['phase'] == 'verify-get', 'original fixed seed GET origin required')
    from si34_fixed_product_usb import validate_usb, execution_budget
    contract = validate_usb(product)
    require(product['capacity_mib'] == observed['capacity_mib'] and
            product['binding'] == source['seed_transfer']['binding'], 'fixed seed and product capacity pairing differs')
    binding = read_json(checked(product['binding']))
    require(binding['inputs']['container'] == source['seed_transfer']['seed'], 'exact staged seed differs')
    return dict(origin=observed, source=source, contract=contract, budget=execution_budget(contract))


def request_shape(value):
    require(type(value) is dict and set(value) == {'schema', 'geometry_receipt', 'parent', 'product'} and
            value['schema'] == REQUEST_SCHEMA, 'explicit cold-product request fields only')


def validate_request(path):
    request_pin = pin(path)
    request = read_json(path)
    request_shape(request)
    selected = origin_product(request['geometry_receipt'], request['product'])
    parent_pin = request['parent']
    parent = read_json(checked(parent_pin))
    plan = read_json(checked(parent['plan']))
    require(parent.get('schema') in ('si34-wfi-stock-segment/1', 'si34-wfi-stock-segment/3'),
            'only real v1 cold or its single v3 attach parent is accepted')
    if parent['schema'] == 'si34-wfi-stock-segment/1':
        cold_pin, cold, cold_plan = parent_pin, parent, plan
    else:
        cold_pin = parent['inputs']['parent']
        cold = read_json(checked(cold_pin))
        cold_plan = read_json(checked(cold['plan']))
        attach_policy(parent, plan, cold_pin, cold)
    cold_policy(cold, cold_plan, selected['origin'])
    from read_si34_power_endpoint import read_endpoint as read_v1
    from read_si34_power_endpoint_v3 import read_endpoint as read_v3
    # Both use their original complete byte parsers, including the historical
    # size bound. A large snapshot is never given continuation qualification.
    for original, reader in ((cold_pin, read_v1), *(() if parent_pin == cold_pin else ((parent_pin, read_v3),))):
        original_plan = read_json(checked(read_json(checked(original))['plan']))
        checked(original_plan['runner'])
        checked(original_plan['preserved_runner'])
        ram, sram, _ = reader(checked(original))
        del ram, sram
    media_integrity(cold)
    if parent_pin != cold_pin:
        media_integrity(parent)
    native_ready(parent['summary'])
    inputs = dict(request=request_pin, geometry_receipt=request['geometry_receipt'],
        parent=parent_pin, parent_plan=parent['plan'], cold_result=cold_pin, cold_plan=cold['plan'],
        snapshot=parent['paired_state']['snapshot'], nand=parent['paired_state']['media'],
        **{role: parent['inputs'][role] for role in ('binary', 'boot1', 'fixed_time')},
        **selected['contract']['inputs'])
    for index, row in enumerate(selected['origin']['verified_current_inputs']):
        inputs['origin_' + str(index)] = row
    for row in inputs.values():
        checked(row)
    require(read_json(checked(request_pin)) == request, 'request changed during preparation')
    return dict(request=request, inputs=inputs, contract=selected['contract'], budget=selected['budget'],
                ancestry=dict(geometry=request['geometry_receipt'], seed_get=selected['origin']['result'],
                              cold=cold_pin, attach=None if parent_pin == cold_pin else parent_pin))


def plan_for(admission, output):
    output, sources = Path(output).resolve(), verify_sources()
    inputs, budget = admission['inputs'], admission['budget']
    preserved_runner = pin(output / 'runner-source.py')
    preserved_contract = pin(output / 'contract-source.py')
    require(all(preserved_runner[k] == sources['runner'][k] for k in ('bytes', 'sha256')) and
            all(preserved_contract[k] == sources['contract'][k] for k in ('bytes', 'sha256')),
            'preserved cold-product sources differ')
    require(budget['nand_audit_max_sites'] == 65536, 'fixed original audit map capacity required')
    environment = environment_for(inputs, output)
    return dict(schema=PLAN_SCHEMA, inputs=inputs, ancestry=admission['ancestry'],
        product_context=admission['request']['product'], USB_contract=admission['contract'], resource_budget=budget,
        runner=sources['runner'], preserved_runner=preserved_runner, contract=sources['contract'],
        preserved_contract=preserved_contract, original_sources=sources['original'],
        argv=argv_for(inputs, output, budget['guest_seconds'], budget['wall_seconds'], budget['instructions'],
                      contract=admission['contract']), environment=environment,
        media_preimage=dict(path=str(output / 'media.raw'), **{k: inputs['nand'][k] for k in ('bytes', 'sha256')}),
        ordinary_key_events=[], ordinary_touch_events=[], ordinary_VBUS_events=[],
        ordinary_USB_actions=admission['request']['product'], host_usb_protocol='native',
        cold_boot1=False, CPU_only_reset=None, snapshot_rewritten=False,
        RAM_or_register_injection=False, device_controls_modified=False, physical_execution=False)


def gate(result, plan):
    require(result.get('schema') == RESULT_SCHEMA and plan.get('schema') == PLAN_SCHEMA,
            'original cold-product result/plan schemas required')
    require(read_json(checked(result['plan'])) == plan, 'pinned original cold-product plan required')
    admission = validate_request(checked(result['inputs']['request']))
    expected_plan = plan_for(admission, Path(result['plan']['path']).parent)
    require(plan == expected_plan and result['inputs'] == admission['inputs'], 'actual cold-product plan differs')
    require(all(result.get(k) is True for k in ('clean', 'inputs_unchanged', 'media_unchanged_during_guest',
            'NAND_audit_complete')) and type(result.get('returncode')) is int and result['returncode'] == 0 and
            result.get('forced_stop') is None and all(result.get(k) is False for k in
            ('snapshot_rewritten', 'RAM_or_register_injection', 'physical_execution')),
            'completed unmodified ordinary upload required')
    require(set(result.get('paired_state') or {}) == {'snapshot', 'media'} and
            result.get('materialization_error') is None, 'original complete emitted state/media pair required')
    require(type(result.get('commits')) is int and type(result.get('mutation_intents')) is int and
            result['commits'] >= 0 and result['mutation_intents'] == result['commits'], 'typed complete NAND counters required')
    summary = result['summary']
    require((summary['model'], summary['product'], summary['ram_mib'], summary['sram_bytes']) ==
            ('cm-cas', 0x110, 32, geometry.SRAM_BYTES) and
            (summary['cm_identity_profile']['name'], summary['cm_identity_profile']['asic_900a0000'],
             summary['cm_identity_profile']['user_hi_900a002c'], summary['cm_identity_profile']['user_lo_900a0028']) ==
            ('observed-cm-cas-20261205', 0x10000101, 0x8c001cc4, 2), 'actual CM identity differs')
    require(summary['snapshot_write_version'] == 0x504e0306 and summary['usb_protocol'] == 'navnet' and
            summary['cm_power_functional']['profile'] == 'si34-cm-power-functional-v2' and
            summary['cm_power_functional']['faults'] == summary['unsupported_accesses'] == 0 and
            summary['halted_exception'] == -1 and
            all(summary['fault_state'][k] == 0 for k in ('address', 'data_status', 'instruction_status')) and
            summary['stop_reason'] == 'usb-actions-complete', 'clean fixed native upload required')
    from si34_fixed_product_usb import readback_receipts, expected_actions, product_receipt, scan_nand_audit
    contract, output = admission['contract'], Path(result['plan']['path']).parent
    require(result['paired_state']['snapshot']['path'] == str(output / 'final.snp') and
            result['paired_state']['media']['path'] == str(output / 'media.raw') and
            result['materialized_media']['delta']['path'] == str(output / 'final.delta'),
            'original emitted snapshot/NAND/delta paths required')
    require([(x['kind'], x['remote']) for x in summary['usb_actions']] == expected_actions(contract) and
            all(x['finished'] and x['progress'] == 100 for x in summary['usb_actions']), 'three PUT/GET actions differ')
    receipts = readback_receipts(contract, output)
    require(result['USB_readbacks'] == receipts and len(receipts) == 3 and
            all(x['received'] and x['exact'] for x in receipts) and
            result['product_transfer'] == product_receipt(contract, True), 'complete fixed product readbacks differ')
    audit = scan_nand_audit(output / 'nand.jsonl', admission['budget']['nand_audit_bytes'])
    require(audit['complete'] and result['NAND_audit'] == audit and result['NAND_audit_error'] is None and
            audit['commits'] == audit['mutation_intents'] == result['commits'] == result['mutation_intents'],
            'original complete NAND audit differs')
    require(result.get('snapshot_execution_resume_permitted') is False and
            result.get('USB_exact_backup_qualified') is False and result.get('host_usb_protocol') == 'native',
            'fixed upload must not grant backup/snapshot qualification')
    require(type(result.get('oom_kill_before')) is int and result.get('oom_kill_after') == result['oom_kill_before'],
            'host OOM counter changed during upload')


def read_uploaded_nand(result_path):
    from read_si34_power_endpoint import _read_endpoint
    before = pin(result_path)
    # Supported shared-byte-parser callback, as used by the original readers;
    # no global substitution, metadata conversion or enlarged parser bound.
    ram, sram, original_read = _read_endpoint(result_path, gate)
    del ram, sram
    result = read_json(result_path)
    proof = media_integrity(result)
    require(proof['mutation_pairs'] == result['NAND_mutation_pairs'], 'recorded exact mutation pairs differ')
    require(pin(result_path) == before, 'upload result changed during observation')
    return dict(schema=READ_SCHEMA, reader=pin(__file__), result=before, original_byte_parser=original_read,
        NAND_integrity=proof, qualified_NAND=result['paired_state']['media'],
        cold_boot1_NAND_input_qualified=True, snapshot_execution_resume_permitted=False,
        execution_resume_permitted=False, source_result_not_transformed=True, guest_execution=False,
        physical_execution=False, filesystem_or_installation_qualified=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    prepare = commands.add_parser('prepare')
    for name in ('geometry-receipt', 'parent', 'product', 'output'):
        prepare.add_argument('--' + name, type=Path, required=True)
    read = commands.add_parser('read')
    for name in ('result', 'output'):
        read.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    require(not args.output.exists(), 'new separate output path required')
    if args.command == 'prepare':
        request = dict(schema=REQUEST_SCHEMA, geometry_receipt=pin(args.geometry_receipt),
                       parent=pin(args.parent), product=read_json(args.product))
        # Do not leave a launchable request unless its complete real ancestry passes.
        temporary = args.output.with_name(args.output.name + '.checking')
        require(not temporary.exists(), 'new preparation path required')
        with temporary.open('x') as stream:
            json.dump(request, stream, indent=2); stream.write('\n')
        try:
            validate_request(temporary)
            temporary.rename(args.output)
        except Exception:
            temporary.unlink()
            raise
    else:
        report = read_uploaded_nand(args.result)
        with args.output.open('x') as stream:
            json.dump(report, stream, indent=2); stream.write('\n')
    print(json.dumps(dict(output=pin(args.output), guest_execution=False)))


if __name__ == '__main__':
    main()
