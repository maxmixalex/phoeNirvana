"""Exact offline container staging through ordinary original3.1 USB only.

PUT completion is transport evidence. Only the following independent GET can
establish exact staged bytes. Neither phase dispatches the Launcher.
"""
import hashlib
from pathlib import Path
import struct

from si34_launcher_manifest import check, read_json, pinned, file_pin, ROOT
from phoeplatform.storage import verify_binding
from live_model_profile import STOCK_MODEL_SHA
from read_stock_vfs import read_ram, Memory, BASE, RAW_SHA

PHASES = ('container-put', 'container-get', 'container-alias-put', 'container-alias-get')
REMOTE = '/phoe-os.pnsc'
READBACK = 'readback-phoe-os.pnsc'
LIMIT = 1024 * 1024


def is_put(phase):
    check(phase in PHASES, 'unknown container phase')
    return phase.endswith('-put')


def remote(phase):
    check(phase in PHASES, 'unknown container phase')
    return REMOTE + ('.tns' if '-alias-' in phase else '')


def readback(phase):
    return READBACK + ('.tns' if '-alias-' in phase else '')


def result_scope(phase, record, accepted):
    result = dict(phase=phase, remote=remote(phase), binding=record['binding']['manifest'],
        container=record['container'], build=record['build'],
        PUT_transport_completed=bool(is_put(phase) and accepted),
        GET_bytes_exact=bool(not is_put(phase) and accepted),
        staged_file_verified=bool(not is_put(phase) and accepted),
        launcher_dispatched=False, ordinary_stock3_1_code_verified=True)
    if '-alias-' in phase:
        result.update(staged_only=True, canonical_container_verified=False,
            promotion_executed=False, existing_container_or_user_files_replaced=False)
    return result


def transfer_argv(phase, container, out):
    check(phase in PHASES, 'unknown container phase')
    action = (['--send-file', container['path'], remote(phase)] if is_put(phase)
              else ['--get-file', remote(phase), str(out / readback(phase))])
    return ['--usb-after-us', '500000', *action, '--stop-after-usb']


def stock_endpoint(parent, build):
    """Compare all build ranges to known original bytes and the live mapping."""
    audit = read_json(pinned(build['audit'], LIMIT))
    spec = audit['source_platform_tuple']['inputs']['stock31_raw']
    raw = pinned(spec, 16 * LIMIT).read_bytes()
    check(spec['sha256'] == RAW_SHA, 'original3.1 source identity differs')
    from collect_static_closure import RANGES
    ranges = dict(RANGES)
    ranges.update(VFS_mount=(0x1036c4ac, 0x1036cbc4),
        native_IRQ_control=(0x102dd578, 0x102dd59c),
        native_task_stack_check=(0x102dd758, 0x102dd7e0),
        native_protect_unprotect=(0x102dd990, 0x102dda58),
        native_current_literal=(0x102dd550, 0x102dd554),
        REL_drive_detach=(0x103b2714, 0x103b2768),
        REL_drive_list_remove=(0x103b2d18, 0x103b2e0c))
    expected = [dict(name=name, address=lo, bytes=hi-lo,
                    sha256=hashlib.sha256(raw[lo-BASE:hi-BASE]).hexdigest())
                for name, (lo, hi) in sorted(ranges.items())]
    check(build['original_function_identity'] == expected,
          'build original function identity differs from original3.1 source')
    snapshot = pinned(parent['paired_state']['snapshot'], 32 * LIMIT)
    ram, layout = read_ram(snapshot, parent['summary'])
    memory = Memory(ram, parent['summary']['ttbr'])
    for row in expected:
        try:
            data = memory.read(row['address'], row['bytes'])
        except ValueError as error:
            raise ValueError('container USB requires original3.1 code mapping: ' + row['name']) from error
        check(hashlib.sha256(data).hexdigest() == row['sha256'],
              'container USB requires original3.1 code: ' + row['name'])
    check(file_pin(snapshot) == parent['paired_state']['snapshot'], 'snapshot changed during stock check')
    return dict(snapshot=parent['paired_state']['snapshot'], original_source=spec,
                code_ranges=expected, snapshot_layout=layout, readonly=True,
                original3_1_code_equal=True, guest_state_changed=False)


def check_put_parent(parent, invocation, plan, expected):
    """Pure receipt checks, also used by negative tests before filesystem writes."""
    put_phase = 'container-alias-put' if expected['remote'] == remote('container-alias-put') else 'container-put'
    check(expected['remote'] == remote(put_phase), 'unknown container remote')
    check(parent['schema'] == 'si34-live-launcher-model-result/2' and
          all(parent.get(k) is True for k in ('model_segment_accepted', 'source_inputs_unchanged',
              'clean_model_segment', 'child_unchanged_during_guest', 'NAND_audit_complete',
              'NAND_intent_commit_order_valid', 'USB_all_actions_complete')) and
          parent['returncode'] == 0 and parent['forced_stop'] is None,
          'container GET requires an accepted clean container PUT')
    check(plan['schema'] == 'si34-live-launcher-execution-plan/2' and
          plan['phase'] == put_phase and plan['guest_executed'] is False and
          plan['physical_execution_allowed'] is False and plan['build'] == expected['build'] and
          invocation['plan'] == parent['plan'] and invocation['inputs']['plan'] == parent['plan'] and
          invocation['argv'] == plan['argv'] and invocation['environment'] == plan['environment'],
          'container PUT plan/invocation/build differs')
    prior = plan['container_staging']
    for name in ('build', 'runtime', 'binding', 'container', 'candidate', 'payload', 'remote'):
        check(prior[name] == expected[name], 'container PUT binding differs: ' + name)
    for name in ('container', 'candidate', 'payload'):
        check(plan['inputs'][name] == invocation['inputs'][name] == expected[name],
              'container PUT input differs: ' + name)
    check(invocation['inputs']['build'] == expected['build'] and
          invocation['inputs']['runtime'] == plan['inputs']['runtime'] == expected['runtime'] and
          invocation['inputs']['container_binding'] == plan['inputs']['container_binding'] == expected['binding']['manifest'],
          'container PUT frozen build/runtime/binding differs')
    check(plan['expected_USB_actions'] == 1 and plan['readbacks'] == {} and
          plan['argv'][-6:] == transfer_argv(put_phase, expected['container'], Path(plan['run_directory'])) and
          parent['materialized_media']['after'] == parent['paired_state']['NAND'] and
          parent['materialized_media']['applied_only_after_guest_terminated'] is True,
          'container PUT transfer or paired media differs')
    summary = parent['summary']; actions = summary['usb_actions']
    check(summary['stop_reason'] == 'usb-actions-complete' and len(actions) == 1 and
          actions[0]['kind'] == 'put-file' and actions[0]['remote'] == remote(put_phase) and
          actions[0]['finished'] is True and actions[0]['progress'] == 100,
          'container PUT did not finish the exact native USB action')
    receipt = parent['container_staging']
    check(receipt == result_scope(put_phase, expected, True), 'container PUT result scope differs')


def prepare(phase, binding_path, build_path, parent_path, inputs, ui):
    check(phase in PHASES, 'unknown container phase')
    check(set(ui) <= {'seconds', 'events'} and ui.get('events', []) == [] and
          type(ui['seconds']) is int and 1 <= ui['seconds'] <= 90,
          'container transfer cannot include UI, document or other USB actions')
    check(inputs['model']['sha256'] == STOCK_MODEL_SHA, 'container staging requires original stock model')
    build_pin = file_pin(build_path); build = read_json(build_path)
    parent = read_json(parent_path)
    check(build['schema'] == 'si34-ordinary-launcher-live-VFS-build/2' and
          all(build.get(k) is False for k in ('physical_launch_allowed', 'installer_created', 'stock_handoff_qualified')),
          'container staging requires the explicit experimental build')
    check(parent['schema'] in ('si34-ordinary-stock-model-result/1', 'si34-live-launcher-model-result/2') and
          parent['model_segment_accepted'] is True and parent['source_inputs_unchanged'] is True,
          'container staging requires an accepted paired endpoint')
    runtime_path = pinned(build['runtime'], LIMIT); runtime = read_json(runtime_path)
    check(runtime['schema'] == 'si3-native-resident-runtime/1' and
          runtime['physical_execution_allowed'] is False, 'runtime scope differs')
    binding = verify_binding(binding_path); storage = binding['storage']
    audit=read_json(pinned(build['audit'],LIMIT))
    check(audit['runtime']==build['runtime'],'build audit/runtime differs')
    check(runtime['storage_binding'] == binding['manifest'] and runtime['storage_identity'] == storage and
          all(runtime[k] == storage[k] for k in ('sectors', 'sector_bytes', 'outer_sectors', 'transaction_protocol')),
          'container binding differs from build runtime')
    expected_identity = bytes.fromhex(storage['uuid']) + struct.pack('<4I', storage['sectors'], storage['file_bytes'], 1, 0)
    check(build['identity_hex'] == expected_identity.hex(), 'container identity differs from Launcher build')
    candidate = next(x for x in build['artifacts'] if x['path'].endswith('/launcher-live-vfs-experimental.tns'))
    check(inputs['candidate'] == candidate and inputs['payload'] == build['paired_payload'],
          'candidate or payload differs from the container build')
    pinned(candidate, 128 * 1024); pinned(build['paired_payload'], 0x700000 - 1)
    check(inputs['snapshot'] == parent['paired_state']['snapshot'], 'container parent snapshot differs')
    record = dict(schema='si34-ordinary-stock-container-staging/1', phase=phase, remote=remote(phase),
        build=build_pin, runtime=build['runtime'], binding=binding, container=binding['inputs']['container'],
        candidate=candidate, payload=build['paired_payload'], accepted_put=None,
        launcher_dispatched=False, physical_execution_allowed=False)
    if not is_put(phase):
        invocation = read_json(pinned(parent['invocation'], LIMIT))
        plan = read_json(pinned(parent['plan'], LIMIT))
        check_put_parent(parent, invocation, plan, record)
        record['accepted_put'] = dict(result=file_pin(parent_path), invocation=parent['invocation'], plan=parent['plan'])
    record['stock_endpoint'] = stock_endpoint(parent, build)
    inputs.update(container=record['container'], runtime=record['runtime'], container_binding=binding['manifest'],
        container_staging_helper=file_pin(Path(__file__)),
        container_storage_validator=file_pin(ROOT / 'host/phoeplatform/storage.py'),
        container_snapshot_reader=file_pin(Path(__file__).with_name('read_stock_vfs.py')),
        container_stock_source=record['stock_endpoint']['original_source'],
        container_build_audit=build['audit'],
        container_stock_ranges=file_pin(Path(__file__).with_name('collect_static_closure.py')))
    if record['accepted_put']:
        inputs.update(container_put_plan=parent['plan'], container_put_invocation=parent['invocation'])
    check(file_pin(build_path) == build_pin and file_pin(runtime_path) == build['runtime'], 'build/runtime changed')
    return record


def validate_plan(plan):
    """Recheck admission immediately before the existing bounded executor runs."""
    check(plan['phase'] in PHASES, 'container record attached to another phase')
    inputs = dict(plan['inputs'])
    actual = prepare(plan['phase'], pinned(inputs['container_binding'], LIMIT),
                     pinned(plan['build'], LIMIT), pinned(plan['source_result'], LIMIT), inputs, plan['UI'])
    check(actual == plan['container_staging'] and inputs == plan['inputs'], 'container admission changed')
    out = Path(plan['run_directory'])
    argv = plan['argv']; transfer = transfer_argv(plan['phase'], inputs['container'], out)
    check(argv[-len(transfer):] == transfer and
          sum(x in ('--send-file', '--get-file') for x in argv) == 1 and
          not any(x in argv for x in ('--key-at-us', '--touch-at-us', '--watch-pc', '--stop-pc', '--usb-protocol', '--usb-list')),
          'container phase contains another input action')
    check(argv[argv.index('--max-guest-us')+1] == str(plan['UI']['seconds'] * 1000000) and
          argv[argv.index('--max-instructions')+1] == '12000000000' and
          argv[argv.index('--max-wall-seconds')+1] == '330', 'container execution bounds differ')
    check(plan['expected_USB_actions'] == 1 and plan['readbacks'] ==
          ({'container': readback(plan['phase'])} if not is_put(plan['phase']) else {}) and
          not plan['paired_payload_uploaded'] and not plan['document_exports'] and
          plan['NAND_relocation'] is not None and plan['experimental_live_transition_possible'] is False,
          'container phase scope differs')
    return actual
