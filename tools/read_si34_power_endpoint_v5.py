#!/usr/bin/env python3
"""Strict schema /5 admission for the fixed 6c product upload and normal UI.

Historical identity gates remain unchanged. The original PN0306 byte parser
compares the emitted SNP, complete COW delta and paired NAND. A fixed upload
requires the matching v4 seed GET and all three complete product readbacks.
"""
from pathlib import Path
import json
from si34_lifecycle_stock import pin
from read_si34_power_endpoint import (require, checked, _read_endpoint,
                                     MODEL_SHA, BOOT_SHA, TIME_SHA, SRAM_BYTES)
from read_si34_power_endpoint_v3 import verify_host_protocol, RUNNER_SHA_V3
from si34_fixed_product_usb import (validate_usb, read_json, expected_actions, readback_receipts,
    execution_budget, scan_nand_audit, product_receipt, parent_context)
from read_si34_power_endpoint_v4 import (CONTRACT_SHA_FIXED,
    verify_sources as verify_v4_sources, gate as seed_gate)

SCHEMA = 'si34-wfi-stock-segment/5'
RUNNER_SHA_V5 = '533b2270edbd621de1a88b86773d885baf0a640009d5d0f499d0dd842fd2e924'
CONTRACT_SHA_PRODUCT = '1c2e98759b360e223d9977f45959d9d6bb0ee722edebba5c1b4dc36233ff40c8'


def verify_sources():
    verify_v4_sources()
    for filename, digest in (
        ('run_si34_wfi_stock_v5.py', RUNNER_SHA_V5),
        ('si34_fixed_product_usb.py', CONTRACT_SHA_PRODUCT),
        ('si34_fixed_seed_usb.py', CONTRACT_SHA_FIXED),
        ('run_si34_wfi_stock_v3.py', RUNNER_SHA_V3)):
        require(pin(Path(__file__).with_name(filename))['sha256'] == digest,
                'reviewed v5 runner/contract source changed: ' + filename)


def gate(result, plan):
    require(result.get('schema') == SCHEMA, 'actual PN0306 v5 runner schema required')
    verify_host_protocol(result, plan)
    require(json.loads(checked(result['plan']).read_text()) == plan, 'actual pinned v5 plan required')
    for key in ('clean', 'inputs_unchanged', 'media_unchanged_during_guest', 'NAND_audit_complete'):
        require(result.get(key) is True, 'unclean power endpoint: ' + key)
    require(type(result.get('returncode')) is int and result['returncode'] == 0 and
            result.get('forced_stop') is None, 'completed power process required')
    for owner in (result, plan):
        require(all(owner.get(k) is False for k in
                    ('snapshot_rewritten', 'RAM_or_register_injection', 'physical_execution')),
                'unmodified offline endpoint required')
    require(plan.get('schema') == 'si34-wfi-stock-plan/5' and
            plan.get('inputs') == result['inputs'] and plan.get('CPU_only_reset') is None and
            plan.get('device_controls_modified') is False, 'ordinary power plan required')
    require(plan['runner']['sha256'] == plan['preserved_runner']['sha256'] == RUNNER_SHA_V5 and
            plan['runner']['bytes'] == plan['preserved_runner']['bytes'],
            'reviewed actual runner identity required')
    require(plan['environment']['PN_NAND_READONLY'] == '1' and
            plan['environment']['PN_HISTORY_SPARSE_FLAGS'] == '1', 'read-only host media required')
    require(type(result.get('commits')) is int and result['commits'] >= 0 and
            result['commits'] == result.get('mutation_intents'), 'NAND transaction audit incomplete')
    require(set(result.get('paired_state') or {}) == {'snapshot', 'media'}, 'actual state/media pair required')
    inputs = result['inputs']
    require([inputs[k]['sha256'] for k in ('binary', 'boot1', 'fixed_time')] ==
            [MODEL_SHA, BOOT_SHA, TIME_SHA], 'reviewed model/Boot1/time required')
    summary = result['summary']
    require((summary['model'], summary['product'], summary['ram_mib'], summary['sram_bytes']) ==
            ('cm-cas', 0x110, 32, SRAM_BYTES), 'observed CM-C CAS32 identity required')
    identity = summary['cm_identity_profile']
    require((identity['name'], identity['asic_900a0000'], identity['user_hi_900a002c'], identity['user_lo_900a0028']) ==
            ('observed-cm-cas-20261205', 0x10000101, 0x8c001cc4, 2), 'CM ASIC profile differs')
    require(summary['snapshot_write_version'] == 0x504e0306 and
            summary['cm_power_functional']['profile'] == 'si34-cm-power-functional-v2' and
            summary['cm_power_functional']['faults'] == 0 and summary['unsupported_accesses'] == 0 and
            summary['halted_exception'] == -1 and
            all(summary['fault_state'][k] == 0 for k in ('address', 'data_status', 'instruction_status')),
            'functional power model endpoint is not clean')
    expected_stop = 'usb-actions-complete' if plan['ordinary_USB_actions'] else 'guest-time-limit'
    require(summary['stop_reason'] == expected_stop, 'unexpected process stop')
    require(plan.get('cold_boot1') is False and 'parent' in result['inputs'],
            'v5 is an ordinary continuation, never a cold/reset conversion')
    for key in ('runner', 'preserved_runner'):
        checked(plan[key])
    verify_sources()
    require(set(plan.get('contract_sources', {})) == {'fixed_product', 'fixed_seed', 'small_usb'} and
            set(plan.get('preserved_contract_sources', {})) == {'fixed_product', 'fixed_seed', 'small_usb'},
            'explicit preserved v5 contract sources required')
    for role, expected_sha in (('fixed_product', CONTRACT_SHA_PRODUCT),
                               ('fixed_seed', CONTRACT_SHA_FIXED), ('small_usb', RUNNER_SHA_V3)):
        actual = plan['contract_sources'][role]; preserved = plan['preserved_contract_sources'][role]
        require(actual['sha256'] == preserved['sha256'] == expected_sha and
                actual['bytes'] == preserved['bytes'], 'reviewed USB helper identity required')
        checked(actual); checked(preserved)
    actions = plan['ordinary_USB_actions']
    contract = validate_usb(actions) if actions is not None else None
    require(plan.get('USB_contract') == contract, 'exact explicit USB contract differs')
    declared = plan.get('resource_budget', {})
    budget = execution_budget(contract, declared.get('guest_seconds'),
                              declared.get('wall_seconds'), declared.get('rss_mib'))
    require(declared == budget, 'exact capacity/phase resource budget required')
    instructions = budget['instructions']
    require(type(plan.get('instruction_limit')) is int and plan['instruction_limit'] == instructions,
            'declared instruction budget differs')
    argv = plan['argv']
    require(argv.count('--max-instructions') == 1 and
            argv[argv.index('--max-instructions')+1] == str(instructions), 'actual instruction budget differs')
    require(result.get('USB_exact_backup_qualified') is False,
            'transport receipt cannot grant backup qualification')
    if contract:
        require(read_json(checked(result['inputs']['usb_actions'])) == actions,
                'actual USB input contract differs')
        require(all(result['inputs'].get(k) == v for k,v in contract['inputs'].items()),
                'declared USB source closure differs')
        actual_actions = summary['usb_actions']
        require([(x['kind'], x['remote']) for x in actual_actions] == expected_actions(contract) and
                all(x['finished'] and x['progress'] == 100 for x in actual_actions),
                'ordinary USB action order or completion differs')
        output = Path(result['plan']['path']).parent
        receipts = readback_receipts(contract, output)
        require(result['USB_readbacks'] == receipts and all(x['received'] and
                (x['expected'] is None or x['exact']) for x in receipts),
                'bounded measured/exact USB receipt differs')
        observed = []
        for index, arg in enumerate(argv):
            if arg in ('--send-file', '--get-file'):
                observed.append(argv[index:index+3])
        expected = [['--send-file', x['local'], x['remote']] for x in contract['send']] + [
            ['--get-file', x['remote'], str(output/x['name'])] for x in contract['get']]
        require(observed == expected, 'actual USB argv differs from explicit contract')
    else:
        require(result['USB_readbacks'] == [] and not any(x in argv for x in ('--send-file', '--get-file')),
                'non-USB continuation contains USB actions')


    for option, expected in (('--max-guest-us', str(budget['guest_seconds'] * 1000000)),
                             ('--max-wall-seconds', str(budget['wall_seconds']))):
        require(argv.count(option) == 1 and argv[argv.index(option)+1] == expected,
                'actual phase time budget differs')
    output = Path(result['plan']['path']).parent
    expected_environment = dict(PN_HISTORY_SPARSE_FLAGS='1', PN_NAND_READONLY='1',
        PN_AUDIT_SNAPSHOT_FLASH=str(output/'media.raw'), PN_AUDIT_SNAPSHOT_BOOT1=inputs['boot1']['path'],
        PN_NAND_AUDIT=str(output/'nand.jsonl'), PN_NAND_AUDIT_MAX_SITES='65536',
        PN_NAND_DELTA=str(output/'final.delta'), LD_PRELOAD=inputs['fixed_time']['path'])
    require(plan['environment'] == expected_environment, 'actual v5 read-only NAND environment differs')
    require(argv.count('--snapshot-in') == 1 and
            argv[argv.index('--snapshot-in')+1] == inputs['snapshot']['path'] and
            not any(x in argv for x in ('--boot1', '--flash', '--entry')),
            'v5 must continue its actual snapshot without a cold/reset substitution')
    audit = scan_nand_audit(output/'nand.jsonl', budget['nand_audit_bytes'])
    require(result.get('NAND_audit_error') is None and result.get('NAND_audit') == audit and
            audit['complete'] and audit['mutation_intents'] == result['mutation_intents'] and
            audit['commits'] == result['commits'], 'complete independently streamed NAND audit differs')
    require(result.get('product_transfer') == product_receipt(contract, True),
            'fixed product receipt cannot imply unperformed full readbacks')
    parent_pin = result['inputs']['parent']
    parent = json.loads(checked(parent_pin).read_text())
    parent_plan = json.loads(checked(parent['plan']).read_text())
    if contract is not None:
        seed_gate(parent, parent_plan)
    context = parent_context(parent, parent_plan, contract)
    require(result.get('product_context') == plan.get('product_context') == context,
            'ordinary product identity context differs')
    require(all(inputs.get(k) == v for k,v in validate_usb(context)['inputs'].items()),
            'product source identity closure differs')
    if contract is not None:
        require(plan['host_usb_protocol'] == 'native' and
                all(plan.get(k) == [] for k in ('ordinary_key_events', 'ordinary_touch_events',
                                               'ordinary_VBUS_events')) and
                not any(x in argv for x in ('--sample-at-us', '--sample-dir', '--key-at-us',
                                            '--touch-at-us', '--usb-vbus-at-us')) and
                argv.count('--io-trace-limit') == 1 and
                argv[argv.index('--io-trace-limit')+1] == '0',
                'fixed product is one isolated stock native USB phase')


def read_endpoint(result_path):
    ram, sram, provenance = _read_endpoint(result_path, gate)
    provenance['shared_byte_parser'] = provenance['reader']
    provenance['reader'] = pin(__file__)
    provenance['USB_transport_does_not_verify_backup'] = True
    provenance['fixed_product_requires_all_full_readbacks'] = True
    return ram, sram, provenance
