#!/usr/bin/env python3
"""Read one completed VBUS segment and distinguish IRQ delivery from native policy.

No guest/model process, NAND materialization, input event or memory write occurs.
The report retains missing links instead of inferring them from final flags.
"""
import argparse
import json
from pathlib import Path

from audit_si34_usb_power_contract import RANGES
from audit_si34_power_paths import code
from si34_native_return_observe import native_locale
from si34_usb_cable_profile import pin
from validate_si34_usb_cable_model import check, exact
from compare_si34_usb_cable_baseline import write


def observe(result_path):
    result_path = result_path.resolve(strict=True)
    result = json.loads(result_path.read_text()); exact(result['plan'])
    plan = json.loads(Path(result['plan']['path']).read_text())
    protected = [pin(result_path), result['plan'], plan['raw'], plan['native_contract'],
        plan['passive_review'], result['model'], *result['outputs'].values()]
    for row in protected: exact(row)
    check(result['model_segment_clean'] and result['source_inputs_unchanged'] and
          result['cable_event_check'] and not result['guest_registers_PC_or_RAM_injection'] and
          not result['host_Reset_requested'] and not result['physical_hardware'], 'unclean cable segment')
    trace = [json.loads(x) for x in Path(result['outputs']['trace.jsonl']['path']).read_text().splitlines()]
    pcs = [x for x in trace if x.get('kind') == 'pc-watch']
    check(pcs == result['native_PC_observations'], 'embedded PC observations differ from trace')
    counts = {x['pc']:x for x in result['summary']['pc_watches']}
    for pc in plan['PC_watches']:
        actual = [x for x in pcs if x['pc'] == pc]
        check(pc in counts and len(actual) == counts[pc]['records'] and
              len(actual) == min(counts[pc]['hits'], plan['watch_limit_per_PC']), 'PC coverage differs')
        check([x['hit'] for x in actual] == list(range(1, len(actual)+1)), 'PC record ordering differs')
    cable = result['cable_events'][0]; start = cable['step']
    at = lambda pc, after=start: [x for x in pcs if x['pc'] == pc and x['step'] >= after]
    def first(pc, after=start, predicate=lambda x: True):
        return next((x for x in at(pc, after) if predicate(x)), None)
    chain = []; cursor = start
    for name, pc in [('ISR',0x10478c3c), ('deferred',0x10478df4),
                     ('input_change_enqueue',0x1047c898), ('get_inputs',0x10478538)]:
        event = first(pc, cursor)
        chain.append(dict(role=name, PC=pc, observed=event is not None, record=event))
        if event: cursor=event['step']+1
    native_stack = first(0x104896e4, cursor)
    publishers = at(0x10322124, cursor)
    subscriptions = []
    for publisher in publishers:
        event_id = 0x710000 | (publisher['registers'][0] + 1)
        consumer = first(0x10103b64, publisher['step']+1,
            lambda x: x['registers'][1] == event_id)
        subscriptions.append(dict(publisher=publisher, event_id=event_id,
            controller=publisher['registers'][1], detail=publisher['registers'][2],
            Charger_consumer=consumer))
    matched = next((x for x in subscriptions if x['controller'] == 0 and x['Charger_consumer']), None)
    after_charger = matched['Charger_consumer']['step']+1 if matched else cursor
    removal = first(0x10104c28, after_charger,
        lambda x: x['registers'][0] == 4 and x['registers'][1] == 0)
    consumer = first(0x10105628, removal['step']+1,
        lambda x: x['registers'][1] == 0x100005) if removal else None
    setter = first(0x10105280, consumer['step']+1,
        lambda x: x['registers'][0] == 2 and x['registers'][1] == 0) if consumer else None
    mmio = [x for x in trace if x.get('kind') == 'mmio' and x['address'] == 0xb00001a4 and x['step'] >= start]
    isr, deferred = chain[0]['record'], chain[1]['record']
    in_isr = [x for x in mmio if isr and deferred and isr['step'] <= x['step'] < deferred['step']]
    original_read = next((x for x in in_isr if not x['write'] and x['value'] == cable['otg_after']), None)
    original_clear = next((x for x in in_isr if x['write'] and
        x['value'] & cable['latched_edges'] == cable['latched_edges']), None)
    final_flags = result['after_power']['provider_flags']
    raw = Path(plan['raw']['path']).read_bytes()
    mem, locale = native_locale(dict(paired_state=dict(snapshot=result['outputs']['final.snp']),
        summary=result['summary']), raw)
    native_code = code(raw, RANGES, mem)
    all_original = all(x['actual_snapshot_equal'] for x in native_code.values())
    required_pcs = [x['PC'] for x in chain] + [0x104896e4,0x10322124,0x10103b64,0x10104c28,0x10105628,0x10105280]
    complete = all(counts[pc]['records'] == counts[pc]['hits'] for pc in required_pcs)
    gates = dict(external_input_asserted_original_USB_IRQ=cable['irq_after'] == 1,
        all_IRQ_to_input_callbacks_observed=all(x['observed'] for x in chain),
        original_ISR_read_latched_OTG=original_read is not None,
        original_ISR_W1C_write=original_clear is not None,
        original_USB_stack_notification=native_stack is not None,
        matching_publisher_to_Charger_subscription=matched is not None,
        original_Charger_provider_removal=removal is not None,
        original_Power_subscription=consumer is not None,
        original_Charger_flag_clear=setter is not None,
        final_provider_flags_all_zero=final_flags == [0]*6,
        endpoint_original_code_verified=all_original, required_PC_record_coverage_complete=complete)
    check(all(pin(x['path']) == x for x in protected), 'read-only input changed')
    return dict(schema='si34-vbus-fall-native-chain-observation/1', reader=pin(__file__),
        result=pin(result_path), model=result['model'], plan=result['plan'],
        outputs=result['outputs'], passive_review=plan['passive_review'],
        native_contract=plan['native_contract'], input_event=cable,
        chain=chain, native_stack_notification=native_stack, subscriptions=subscriptions,
        Charger_provider_removal=removal, Power_subscription=consumer, Charger_flag_setter=setter,
        ISR_OTG_read=original_read, ISR_OTG_clear=original_clear, all_OTG_MMIO=mmio,
        PC_coverage=list(counts.values()), checks=gates,
        modeled_native_cable_path_observed=all(gates.values()),
        before_power=result['before_power'], after_power=result['after_power'],
        endpoint_native_code=[{k:v for k,v in x.items() if k != 'disassembly'} for x in native_code.values()],
        locale=locale, original_sources_and_outputs_unchanged=True,
        additional_guest_runs=0, guest_memory_written=False, NAND_media_written=False,
        observation_scope='One awake CM-C CAS idealized VBUS fall; no keyed power request or wake trial',
        physical_cable_electrical_timing_qualified=False, deep_sleep_qualified=False,
        future_model_runs_must_bind_new_profile=True)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--result',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
    a=p.parse_args(); report=observe(a.result); write(a.output,report)
    print(json.dumps(dict(report=pin(a.output), modeled_native_cable_path_observed=
        report['modeled_native_cable_path_observed'], checks=report['checks'])))


if __name__=='__main__': main()
