#!/usr/bin/env python3
"""Read the retained ordinary endpoint and exact native USB/power/timer code.

No guest instructions, native callbacks or NAND I/O are executed by this audit.
"""
import argparse
from fractions import Fraction
import hashlib
import json
from pathlib import Path
from audit_si34_power_paths import CM24, check, code, pin, u32
from si34_native_return_observe import native_locale

RANGES = {
    'TDI_OTG_get_inputs': (0x10478538, 0x104785f4),
    'TDI_IRQ_registration_and_enables': (0x10478aac, 0x10478c2c),
    'TDI_OTG_ISR': (0x10478c3c, 0x10478df4),
    'TDI_OTG_deferred_callback': (0x10478df4, 0x10478e98),
    'OTG_event_queue': (0x1047c4bc, 0x1047c640),
    'OTG_input_change_enqueue': (0x1047c898, 0x1047c8a0),
    'USB_native_MMIO_adapter': (0x104895e8, 0x10489618),
    'USB_stack_notification': (0x104896e4, 0x104898c0),
    'USB_event_publisher': (0x10322124, 0x1032223c),
    'charger_event_consumer': (0x10103b64, 0x10103dc8),
    'charger_registration': (0x10104298, 0x101043b4),
    'charger_state_handlers': (0x101039d0, 0x10103b00),
    'power_provider_publish': (0x10104c28, 0x10104c64),
    'power_provider_event_consumer': (0x10105628, 0x10105964),
    'display_and_UI_timeout_setup': (0x10105ab0, 0x10105b48),
    'native_UserOff_handler': (0x10105ef0, 0x10105f18),
    'native_timer_init': (0x1042b9ec, 0x1042ba54),
    'native_tick_get_set': (0x1042c698, 0x1042c6b0),
    'native_tick_IRQ': (0x1042c72c, 0x1042c844),
}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--cm24', type=Path, required=True)
    p.add_argument('--result', type=Path, required=True)
    p.add_argument('--host-tests', type=Path, required=True)
    p.add_argument('--output', type=Path, required=True)
    a = p.parse_args()
    raw_pin = pin(a.cm24); check(raw_pin['sha256'] == CM24, 'exact CM24 source required')
    raw = a.cm24.read_bytes(); result = json.loads(a.result.read_text())
    check(result['model_segment_accepted'] and result['source_inputs_unchanged'] and
          not result['guest_registers_or_PC_changed'], 'unqualified parent')
    snapshot = result['paired_state']['snapshot']
    check(pin(snapshot['path']) == snapshot, 'snapshot pin differs')
    mem, locale = native_locale(result, raw)
    sources = code(raw, RANGES, mem)
    check(mem.u32(0x11415aac) == 0x10322124, 'current native USB callback differs')
    # IRQ registration passes the ISR and deferred function as native arguments.
    check(u32(raw, 0x10478c2c) == 0x10478c3c and u32(raw, 0x10478c30) == 0x10478df4,
          'TDI interrupt registration literal differs')
    check(u32(raw, 0x11331524) == 0x10478538, 'native get-inputs vtable differs')
    check(u32(raw, 0x10105ae0) == 0x1130eb38 and u32(raw, 0x10105b3c) == 0x1130eb38,
          'PWR timer owner context differs')
    check(u32(raw, 0x10105abc) == 0xe59320b0 and u32(raw, 0x10105b18) == 0xe59320ac,
          'wireless/UI timeout source offsets differ')
    check(u32(raw, 0x1042c674) == 0x11486a34 and u32(raw, 0x1042c678) == 0x11486a4c,
          'native tick/deadline objects differ')
    timers = result['summary']['cx_timers']
    timer = next(x for x in timers if (x['pair'], x['timer']) == (2, 0))
    check(timer['load'] == 20 and timer['control'] == 0xe6, 'current kernel timer differs')
    check(result['summary']['schedule']['clock_rates'][5] == 32768, '32K model source differs')
    host = json.loads(a.host_tests.read_text())
    check(host['passed'] and host['core']['timer_period'] == 336 and
          host['core']['timer_edges_in_32768_inputs'] == 97, 'actual model timer test missing')
    UI, wireless = mem.u32(0x1130ebe4), mem.u32(0x1130ebe8)
    check((UI, wireless) == (30000, 360000), 'timeout configuration differs')
    rate = Fraction(32768, 336)
    report = dict(schema='si34-usb-power-native-contract/1', tool=pin(__file__), raw=raw_pin,
        result=pin(a.result), snapshot=snapshot, recorded_NAND=result['paired_state']['NAND'],
        NAND_file_read=False, guest_executed=False, native_callback_executed=False,
        locale=locale, source_code=sources,
        actual_USB_callback=dict(slot=0x11415aac, value=mem.u32(0x11415aac)),
        native_static_chain=[
            dict(pc=0x10478c3c, role='OTG ISR reads offset 0x1a4, masks enabled edge bits and W1C clears them'),
            dict(pc=0x10478df4, role='deferred callback consumes flags set by ISR'),
            dict(pc=0x1047c898, role='enqueues input-change event 1 through the original OTG queue'),
            dict(pc=0x10478538, role='native get-inputs reads ID/AVV/ASV/BSV/BSE and PORTSC'),
            dict(pc=0x104896e4, role='USB stack emits native events and USB provider changes'),
            dict(pc=0x10322124, role='actual registered callback publishes 0x710000 | (event+1), controller byte and detail'),
            dict(pc=0x10103b64, role='registered Charger consumer handles 0x710009/0a/0b/03/0d'),
            dict(pc=0x10104c28, role='provider publisher emits 0x100005, mask with removal bit31'),
            dict(pc=0x10105628, role='power consumer updates its own flags; removal drives native USB Unplug event14')],
        static_chain_limit='Registration/dispatch/dataflow proof, not a claim that the new event has traversed this chain',
        timer=dict(object=0x113f7098, enabled=mem.u8(0x113f70b8),
            retained_initial_ticks=mem.u32(0x113f70c0), callback=mem.u32(0x113f70b0),
            UI_timeout=dict(setter=0x10105b0c, context_offset=0xac, ticks=UI, UserOff_caller=0x10105ef0),
            DisplayOffTimeout=dict(handler=0x10105aec, setter=0x10105ab0, context_offset=0xb0, ticks=wireless),
            native_tick_IRQ=0x1042c72c, tick_address=0x11486a34, tick_value=mem.u32(0x11486a34),
            deadline_address=0x11486a4c, deadline=mem.u32(0x11486a4c),
            timer_MMIO=0x900d0000, actual_timer=timer, model_input_hz=32768,
            actual_model_period_inputs=336, periodic_edge_rate_fraction=str(rate),
            periodic_edge_rate_hz=float(rate),
            modeled_UI_timeout_seconds_if_every_IRQ_delivered=float(UI / rate),
            modeled_wireless_timeout_seconds_if_every_IRQ_delivered=float(wireless / rate),
            physical_seconds_qualified=False, IRQ_coalescing_or_masking_can_extend_delivery=True,
            host_component_test=pin(a.host_tests)),
        controller_IP_sources=[
            dict(url='https://www.nxp.com/docs/en/user-guide/UM10362.pdf', revision='Rev. 1, 7 December 2012',
                 pages='142-144', table=127, scope='OTG input/edge/enable layout, no TI electrical qualification'),
            dict(url='https://www.nxp.com/docs/en/reference-manual/MCF54418RM.pdf',
                 page=572, scope='Device PORTSC CCS is not cable-removal status; PE/CSC are not host-mode events')],
        guest_watch_plan=[0x10478c3c, 0x10478df4, 0x1047c898, 0x10478538,
            0x104896e4, 0x10322124, 0x10103b64, 0x10104c28, 0x10105628,
            0x10105ef0, 0x10105550, 0x10105ab0, 0x10105b0c, 0x10105e10, 0x10105ec0],
        whole_system_cable_qualified=False, deep_sleep_qualified=False)
    check(pin(snapshot['path']) == snapshot, 'audit input changed')
    a.output.parent.mkdir(parents=True, exist_ok=True)
    with a.output.open('x') as f: f.write(json.dumps(report, indent=2) + '\n')
    print(json.dumps(dict(report=pin(a.output), native_ranges=len(sources), timer=report['timer'])))


if __name__ == '__main__':
    main()
