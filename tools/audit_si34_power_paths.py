#!/usr/bin/env python3
"""Read exact CM24/stock power code, retained snapshots and old comparison data.

This is a host reader. It never executes guest instructions, changes a model,
materializes media, issues USB events, or calls a power-management function.
"""
import argparse
import gzip
import hashlib
import json
from pathlib import Path
import struct
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
from si34_native_return_observe import native_locale
from verify_si2_runtime_state import Snapshot

BASE = 0x10000000
CM24 = '84fc9beb8e60ed643109bb264c8a538dc056142d425f3bf304d4919e5e3640bc'
STOCK31 = 'c4adaaf100a51a015587ed788f32fad77c4452dca1cc94ca644db08de5a3477d'
MODEL = '119a840670c477bd88eb1e5aa727c5396469691745212a8a474b90662810353a'
CM_RANGES = {
    'PMU_lookup': (0x10001df8, 0x10001e24),
    'ON_and_idle': (0x10001f40, 0x10001f70),
    'PMU_power_request': (0x10002158, 0x10002184),
    'class15_predicate': (0x10074fcc, 0x10075030),
    'device_null_dispatch': (0x100754b0, 0x10075500),
    'off_mode_selector': (0x1010530c, 0x10105470),
    'which_off_dispatch': (0x10105550, 0x10105628),
    'display_off_entry_and_timer': (0x10105a88, 0x10105b0c),
    'standby_off_hibernate_entries': (0x10105e10, 0x10105ed0),
    'native_PM_backends': (0x101074d8, 0x101077a8),
    'CXII_DDR_dependency': (0x10107188, 0x10107214),
    'native_PM_power_modes': (0x10104b64, 0x10104be4),
    'idle_registration': (0x114ff04c, 0x114ff064),
    'idle_slot_setter': (0x1042bd0c, 0x1042bd20),
    'scheduler_idle_dispatch': (0x1042bfe0, 0x1042c014),
    'timer_reset': (0x103a8a54, 0x103a8ad0),
}
STOCK_RANGES = {
    'stock_DMA_query_layouts': (0x100b3f8c, 0x100b3fe4),
    'stock_Off_DMA_poll': (0x100b58f0, 0x100b5908),
    'stock_idle_and_reduced_clock': (0x100b6f00, 0x100b7030),
    'stock_clock_switch': (0x100b7030, 0x100b70bc),
    'stock_SDRAM_pause_sleep_restore': (0x100b70bc, 0x100b71a0),
}


def check(ok, message):
    if not ok:
        raise ValueError(message)


def pin(path):
    path = Path(path).resolve(strict=True)
    data = path.read_bytes()
    return dict(path=str(path), bytes=len(data), sha256=hashlib.sha256(data).hexdigest())


def load(path):
    return json.loads(Path(path).read_text())


def u32(raw, address):
    return struct.unpack_from('<I', raw, address - BASE)[0]


def string(raw, address):
    check(BASE <= address < BASE + len(raw), 'string address outside raw')
    data = raw[address - BASE:address - BASE + 96]
    check(b'\0' in data, 'unbounded native name')
    return data.split(b'\0')[0].decode('ascii')


def code(raw, ranges, memory=None):
    disassembler = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    disassembler.skipdata = True
    result = {}
    for name, (lo, hi) in ranges.items():
        data = raw[lo - BASE:hi - BASE]
        if memory:
            check(memory.read(lo, hi - lo) == data, 'live native code differs: ' + name)
        result[name] = dict(address=lo, end=hi, bytes=len(data),
            sha256=hashlib.sha256(data).hexdigest(), actual_snapshot_equal=bool(memory),
            disassembly=[dict(pc=x.address, bytes=x.bytes.hex(), instruction=x.mnemonic + ' ' + x.op_str)
                         for x in disassembler.disasm(data, lo)])
    return result


def baseline(path):
    result = load(path)
    check(result['model_segment_accepted'] and result['source_inputs_unchanged'], 'old run unaccepted')
    plan_path = Path(path).parent / 'PLAN.json'
    plan = load(plan_path)
    check(plan['inputs']['model']['sha256'] == MODEL, 'old comparison model identity')
    check(not plan['expected_USB_actions'], 'old comparison had USB actions')
    check(not result['summary']['pc_watches'], 'old baseline has unexpected watches')
    with gzip.open(Path(path).parent / 'trace.jsonl.gz', 'rt') as stream:
        power = [x for line in stream if (x := json.loads(line)).get('kind') == 'power-state']
    frames = [load(p) for p in sorted(Path(path).parent.glob('frame-*.json'))]
    check(len(frames) == 7 and power, 'old baseline frame/trace incomplete')
    summary = result['summary']
    return dict(result=pin(path), plan=pin(plan_path), original_UI=plan['UI'],
        model=plan['inputs']['model'], paired_state_recorded=result['paired_state'],
        old_pair_reopened=False, USB_actions=plan['expected_USB_actions'],
        timed_keys=summary['timed_key_events'], usb_host=summary['usb_host'],
        usb_device=summary['usb_device'], cpu_events=summary['interrupt_state']['cpu_events'],
        final_pc=summary['pc'], clock_rates=summary['schedule']['clock_rates'],
        frames=[{k:x[k] for k in ('requested_ns', 'pc', 'instructions',
            'exception_counts', 'scheduler_event_counts', 'lcd_control')} for x in frames],
        power_states=power, firmware_PM_branch_watched=False,
        cable_detach_exercised=False, deep_sleep_qualified=False)


def states(raw):
    event_names = [string(raw, u32(raw, 0x1130ecc8 + i * 4)) for i in range(21)]
    state_names = [string(raw, u32(raw, 0x1130ec80 + i * 4)) for i in range(18)]
    result = []
    for i, name in enumerate(state_names):
        handler = u32(raw, 0x1130ebf0 + i * 8)
        row = u32(raw, 0x1130ebf4 + i * 8)
        transitions = []
        for j, event in enumerate(event_names):
            target = u32(raw, row + j * 4)
            if target == 0xffffffff:
                continue
            check(target < len(state_names), 'native power state target')
            transitions.append(dict(event=j, name=event, next=target, next_name=state_names[target]))
        result.append(dict(index=i, name=name, handler=handler, table=row, transitions=transitions))
    return result


def current(path, raw):
    result = load(path)
    check(result['model_segment_accepted'] and result['source_inputs_unchanged'] and
          not result['guest_registers_or_PC_changed'] and not result['physical_hardware'],
          'current result is not an accepted ordinary run')
    snap = result['paired_state']['snapshot']
    check(pin(snap['path']) == snap, 'current snapshot identity')
    memory, locale = native_locale(result, raw)
    sources = code(raw, CM_RANGES, memory)
    for lo, hi in ((0x10b23258, 0x10b232b4), (0x1130ebf0, 0x1130f2b0)):
        check(memory.read(lo, hi - lo) == raw[lo - BASE:hi - BASE],
              'live power provider/state tables differ')
    start, end = u32(raw, 0x10074c64), u32(raw, 0x10074c68)
    check(start == 0x10af7cd8 and end == 0x10af7d84, 'registry bounds changed')
    devices = []
    for slot in range(start, end, 4):
        obj = memory.u32(slot)
        if memory.u32(obj + 0x64) == 15:
            devices.append(dict(slot=slot, address=obj, initialized_handler=memory.u32(obj + 0xc),
                predicate=memory.u32(obj + 8), init_status=memory.u32(obj + 0x10),
                name=memory.read(memory.u32(obj + 0x6c), 32).split(b'\0')[0].decode('ascii'),
                operation_handler=memory.u32(obj + 0x70)))
    check(len(devices) == 1 and devices[0]['predicate'] == 0x100750b0, 'class15 registry differs')
    cached_handle = memory.u32(u32(raw, 0x10001e20) + 4)
    asic_cache = u32(raw, 0x10075028)
    asic_expected = u32(raw, 0x1007502c)
    asic_actual = memory.u32(asic_cache)
    check(asic_expected == 0x202 and asic_actual == 0x101 and cached_handle == 0,
          'CM PMU absence no longer matches the inspected endpoint')
    context = u32(raw, 0x10105454)
    flags = [memory.u32(context + 0x4c + 4 * i) for i in range(6)]
    source_names = [string(raw, u32(raw, 0x10b23258 + 4 * i)) for i in range(6)]
    mode_map = list(raw[0x10b23288 - BASE:0x10b2328e - BASE])
    mode_names = [string(raw, u32(raw, 0x10b2329c + 4 * i)) for i in range(6)]
    override = memory.u8(context)
    check(override == 0 and mode_map == [0, 1, 1, 2, 2, 3], 'unexpected current power selector')
    selected_source = next((i for i, value in enumerate(flags) if value), None)
    mode = mode_map[selected_source] if selected_source is not None else 4
    events = [10, 9, 8, 7, 6, 13]
    destination = [13, 12, 11, 10, 9, 7]
    check([u32(raw, 0x10105574 + i * 4) for i in range(6)] ==
          [0x101055a4, 0x101055bc, 0x101055d4, 0x101055ec, 0x10105604, 0x1010558c],
          'native mode dispatch table changed')
    check(memory.u32(0x11330974) == 0x10001f58, 'idle callback differs')
    return dict(result=pin(path), snapshot=snap, recorded_NAND=result['paired_state']['NAND'],
        NAND_media_file_read_or_copied=False, locale=locale['locale'], TTBR=result['summary']['ttbr'],
        actual_SRAM_translation=True, source_code=sources, class15_devices=devices,
        cached_PMU_handle=cached_handle, asic_cache_address=asic_cache,
        asic_actual=asic_actual, asic_predicate_expected=asic_expected,
        null_dispatch_result_signed=-4, null_dispatch_executed_by_this_audit=False,
        idle_callback_slot=0x11330974, idle_callback=0x10001f58,
        power_context=context, mode_override=override, actual_provider_and_state_tables_equal=True,
        provider_flags=[dict(index=i, name=name, value=flags[i], mapped_mode=mode_map[i])
                        for i, name in enumerate(source_names)],
        inferred_next_off=dict(inference_only=True, selected_provider=selected_source,
            mode=mode, mode_name=mode_names[mode], event=events[mode], state=destination[mode],
            state_name=states(raw)[destination[mode]]['name'],
            not_a_record_of_an_executed_Off_request=True),
        actual_power_state=memory.u32(0x1130ebd0),
        PWR_TO=dict(address=0x113f7098, magic=memory.u32(0x113f70a4),
            callback=memory.u32(0x113f70b0), enabled_byte=memory.u8(0x113f70b8),
            initial_ticks=memory.u32(0x113f70c0), reschedule_ticks=memory.u32(0x113f70c4)),
        UI_timeout_ticks=memory.u32(0x1130ebe4), wireless_timeout_ticks=memory.u32(0x1130ebe8),
        APD_records=[list(struct.unpack('<5I', memory.read(0x113f4b48 + i * 20, 20)))
                     for i in range(5)], physical_time_unit_not_assumed=True)


def stock_idle(path, raw):
    result = load(path)
    check(result['model_segment_accepted'] and result['source_inputs_unchanged'], 'stock return unaccepted')
    pair = result['paired_state']; check(pin(pair['snapshot']['path']) == pair['snapshot'], 'stock snapshot pin')
    snapshot = Snapshot(pair['snapshot']['path'], {'nand':4232, 'arm':204, 'cpu_events':4})
    snapshot.f.seek(snapshot.memory_offset + 0x80000 + 32 * 1024 * 1024)
    sram = snapshot.exact(65536) + snapshot.exact(65536)
    snapshot.finish()
    address, original, size = 0xa4009828, 0x100b6edc, 80
    actual = sram[address - 0xa4000000:address - 0xa4000000 + size]
    check(actual == raw[original - BASE:original - BASE + size], 'stock SRAM idle body differs')
    check(raw.find(actual) == original - BASE and raw.find(actual, original - BASE + 1) < 0,
          'stock idle source match not unique')
    return dict(result=pin(path), snapshot=pair['snapshot'], source=original, actual_SRAM=address,
        bytes=size, sha256=hashlib.sha256(actual).hexdigest(), unique_exact_match=True,
        old_idle_body_source=0x100b6f00, actual_WFI_pc=0xa4009850,
        endpoint_pc=result['summary']['pc'], source_code=code(raw, STOCK_RANGES),
        low_power_routines_executed_by_this_audit=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('cm24', 'stock31', 'current-result', 'stock-result',
                 'stock-comparison', 'cm24-comparison', 'model-build', 'model-source', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    check(not args.output.exists(), 'output must be new')
    cm24, stock = args.cm24.read_bytes(), args.stock31.read_bytes()
    check(pin(args.cm24)['sha256'] == CM24 and pin(args.stock31)['sha256'] == STOCK31, 'raw identity')
    build = load(args.model_build)
    check(pin(build['binary']['path']) == build['binary'] and build['binary']['sha256'] == MODEL,
          'model identity')
    source_names = ('misc.c', 'coproc.cpp', 'emu.cpp', 'usb.c', 'usblink.c', 'keypad.cpp', 'cx2.cpp')
    sources = [pin(args.model_source / n) for n in source_names]
    for entry in build['changed_model_files']:
        if entry['path'] == 'core-usb-pmu-pl022-v2/emu.cpp':
            check(next(x for x in sources if x['path'].endswith('/emu.cpp'))['sha256'] == entry['sha256'],
                  'model emu.cpp does not match build')
    before = [pin(p) for p in (args.cm24, args.stock31, args.current_result, args.stock_result,
                               args.stock_comparison, args.cm24_comparison, args.model_build)]
    old, new = baseline(args.stock_comparison), baseline(args.cm24_comparison)
    check(old['original_UI'] == new['original_UI'], 'baseline UI timing changed')
    live = current(args.current_result, cm24)
    original = stock_idle(args.stock_result, stock)
    check(cm24[0x1f58:0x1f64] == stock[0xb6f00:0xb6f0c], 'idle body equality')
    report = dict(schema='si34-power-path-readonly-audit/1', inputs=before, model_sources=sources,
        model_binary=build['binary'], model_build_source_lock=build['source_lock_sha256'],
        old_comparison=dict(stock31=old, CM24_1792=new, same_UI_but_different_USB_device_state=True,
            no_native_PM_branch_trace=True), current=live, stock_idle=original,
        state_machine=states(cm24), everyday_idle_bodies_identical=True,
        static_paths={
            'Standby': [0x10105e10, 0x10107614, 0x10104b6c, 0x10002158, 0x10001df8, 0x100754b0],
            'Hibernate': [0x10105ec0, 0x101074d8, 0x10104b64, 0x10002158, 0x10001df8, 0x100754b0],
            'PMU_request_modes': dict(standby=0x11, hibernate=0x12),
            'PMU_ioctl_command': u32(cm24, 0x10002180),
            'stock_SDRAM_sleep': [0x100b70bc, 0x8fff0004],
            'stock_SDRAM_restore': [0x100b7110, 0x8fff0004],
        },
        model_semantics={
            'host_connected_false_is_not_cable_detach': True,
            'host_queue_reset_clears_device_PORTSC_OTGSC': False,
            'USB_reset_PORTSC': 0xec000004, 'USB_reset_OTGSC': 0xf20,
            'USB_source_comment_no_plug_OTGSC': 0x1120,
            'USB_PORTSC_guest_write_implemented': False,
            'CM_WAKE_MASK_stored_not_used_to_stop_CPU': True,
            'CM_PMU_0x0c_models_only_clock_update_mask_0x4': True,
            'CXII_EVENT_SLEEP_not_CM_contract': True,
            'WFI_EVENT_WAITING_implemented': True,
            'SDRAM_command_updates_status_without_electrical_self_refresh': True,
            'power_model_or_USB_cable_model_changed': False,
        },
        next_observation_requirements=[
            'A separately audited model cable event must update controller/session/OTG/IRQ state; no snapshot or guest RAM edits.',
            'Watch User Off, Which Off, selected display/standby/hibernate handler, PMU lookup and dispatch return.',
            'Read original provider flags, SM state, PWR_TO enable/count and APD records at normal off/wake endpoints.',
            'Derive actual guest timer ticks before choosing an extended interval; do not treat 30000 ticks as 30000 milliseconds.',
            'Prove CM low-power backend closure separately from everyday WFI and display disable.',
        ],
        limits=[
            'The old off intervals have no PM-function watches; no exact old branch is inferred from LCD state.',
            'Current provider flags predict a later off choice; this audit does not execute that choice.',
            'No pristine CXII image or earliest WFI-patch provenance was recovered by this audit.',
            'Model defects and CM24 PMU backend absence are separate evidence; neither alone explains all old observations.',
            'No guest, physical device, NAND mutation, cable detach, deep sleep or electrical power test was performed.',
        ],
        guest_executed=False, NAND_media_file_read_or_written=False, input_state_changed=False,
        deep_sleep_qualified=False, physical_power_verified=False,
        tool=pin(__file__), reader_dependencies=[pin(Path(__file__).parent / n) for n in
            ('si34_native_return_observe.py', 'verify_si2_runtime_state.py', 'si34_launcher_handoff/read_stock_vfs.py')])
    check(before == [pin(x['path']) for x in before] and sources == [pin(x['path']) for x in sources],
          'an input changed during audit')
    check(pin(live['snapshot']['path']) == live['snapshot'] and
          pin(original['snapshot']['path']) == original['snapshot'], 'snapshot changed during audit')
    with args.output.open('x') as stream:
        json.dump(report, stream, indent=2); stream.write('\n')
    print(json.dumps(dict(report=pin(args.output), next_off=live['inferred_next_off'],
                         missing_PMU_handle=live['cached_PMU_handle'], guest_executed=False)))


if __name__ == '__main__':
    main()
