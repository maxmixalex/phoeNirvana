#!/usr/bin/env python3
"""Read the new composed-model cold baseline and strict original Off failure.

No guest execution or failed-state continuation. Reconstruct the source SRAM
fragment from already retained original instruction bytes, then compare it with
the actual runtime table and SRAM in both newly emitted snapshots.
"""
import argparse
import hashlib
import json
from pathlib import Path
from elftools.elf.elffile import ELFFile
from review_si34_wfi_stock import MISC, observe
from si34_lifecycle_stock import pin, save


def read(path):
    return json.loads(path.read_text())


def review(workspace):
    base = workspace / 'work-power'; repo = Path(__file__).resolve().parents[1]
    model = base / 'wfi-vbus-build-r1/combined'
    build = read(model / 'build.json'); tests = read(base / 'wfi-vbus-component-r1/RESULT.json')
    assert build['compiled'] and tests['passed'] and tests['actual_frontend_binary'] == build['binary']
    for x in build['compiled_inputs']:
        assert pin(x['path']) == {k:x[k] for k in ('path','bytes','sha256')}
    assert pin(build['binary']['path']) == build['binary']
    assert tests['core']['cases'] == 87 and tests['frontend']['cases'] == 11
    assert len(tests['actual_frontend_CLI']) == 15
    with Path(build['binary']['path']).open('rb') as f:
        sym = ELFFile(f).get_section_by_name('.symtab')
        sizes = {n:sym.get_symbol_by_name(n)[0]['st_size'] for n in MISC}
    old_review = read(base / 'stock-wfi-review-r3/REPORT.json')
    assert sizes == old_review['ELF_misc_symbol_sizes']
    native = repo / 'evidence/si34-reset-cpu-irq/20261209/NATIVE-IRQ-R2.json'
    original = read(native)['original_code']
    closure = repo / 'evidence/si34-power-off-closure/20261209/REPORT.json'
    for name in ('Off_entry_and_IRQ_disable', 'Off_CM_broadcast_then_DMA_poll',
                 'OTG_ID_query', 'OTG_GPIO_branch'):
        row = read(closure)['original_CM31_code'][name]
        original[name] = dict(start=row['start'], bytes=row['bytes'], hex=row['original_hex'])
    old_power = repo / 'evidence/si34-power/stock-off-dma-20261209/PLAN.json'
    fragment = read(old_power)['original_source']['SRAM_power_leaves']
    instructions = fragment['disassembly']
    assert [x['pc'] for x in instructions] == list(range(fragment['address'], fragment['end'], 4))
    source = b''.join(bytes.fromhex(x['bytes']) for x in instructions)
    assert len(source) == fragment['bytes'] and hashlib.sha256(source).hexdigest() == fragment['sha256']
    names = ('stock-cold-corrected-r1', 'stock-cold-wfi-vbus-r1', 'stock-wfi-vbus-off-r1')
    runs = {}
    for name in names:
        d = base / name; r = read(d / 'RESULT.json')
        assert r['inputs_unchanged'] and r['NAND_audit_complete']
        assert r['mutation_intents'] == r['commits'] and not r['forced_stop']
        for x in r['inputs'].values():
            assert pin(x['path']) == x
        assert pin(d / 'PLAN.json') == r['plan']
        plan = read(d / 'PLAN.json')
        if 'preserved_runner' in plan:
            assert pin(plan['preserved_runner']['path']) == plan['preserved_runner']
        state = observe(d / 'final.snp', sizes, old_review['compiler_layout'], original, source)
        assert all(state['original_code_equal'].values())
        rows = [json.loads(x) for x in (d / 'trace.jsonl').read_text().splitlines()]
        runs[name] = dict(result=pin(d/'RESULT.json'), plan=pin(d/'PLAN.json'),
                          snapshot=pin(d/'final.snp'), frame=pin(d/'frame.ppm'),
                          trace=pin(d/'trace.jsonl'), clean=r['clean'],
                          summary=r['summary'], final=state,
                          parent_pair=r['inputs'].get('parent'),
                          selected_events=[x for x in rows if x['kind'] in
                            ('configuration','canonical-model-profile','usb-vbus-input',
                             'guest-time-key-event','power-state','usb-pmu-gate-fault')])
    old, cold, off = [runs[n] for n in names]
    assert old['clean'] and cold['clean'] and not off['clean']
    fields = ('RAM_SHA256','SRAM_SHA256','CPU_hex','cpu_events','keypad','misc_SHA256',
              'callbacks','native_current','native_execute','power_backend')
    state_equal = {k:old['final'][k] == cold['final'][k] for k in fields}
    assert all(state_equal.values())
    assert old['summary']['instructions'] == cold['summary']['instructions']
    old_r, cold_r = [read(base/n/'RESULT.json')for n in names[:2]]
    assert old_r['paired_state']['media']['sha256'] == cold_r['paired_state']['media']['sha256']
    assert old['frame']['sha256'] == cold['frame']['sha256']
    s = off['summary']; events = off['selected_events']
    assert s['stop_reason'] == 'usb-pmu-gate-fault' and s['unsupported_accesses'] == 1
    assert s['last_instruction_pc'] == 0x100b3114 and s['pc'] == 0x100b3118
    assert s['machine_resets'] == 0 and s['scheduler_resets'] == 0
    cable = s['usb_vbus_events']; assert len(cable) == 1
    assert cable[0]['status'] == 0 and cable[0]['missing_gates'] == 0
    assert cable[0]['requested_ns'] == cable[0]['applied_ns'] == 500000000
    assert all(x['applied'] for x in s['timed_key_events'])
    faults = [x for x in events if x['kind'] == 'usb-pmu-gate-fault']; assert len(faults) == 1
    fault = faults[0]
    assert fault['address'] == 0xb00001a4 and fault['missing_mask'] == 7
    assert not fault['device_state_accessed'] and not fault['read_value_valid']
    watches = {x['pc']:x['hits']for x in s['pc_watches']}
    assert watches[0x100b5414] == 1 and watches[0x100b58f8] == 0
    rows = [json.loads(x)for x in (base/names[2]/'trace.jsonl').read_text().splitlines()]
    mmio = [x for x in rows if x['kind'] == 'mmio']
    assert len(mmio) == s['mmio_accesses']
    assert not any(0xbc000000 <= x['address'] < 0xbc010000 for x in mmio)
    assert not any(0x90120000 <= x['address'] < 0x90130000 for x in mmio)
    # Follow actual guest shutdown operations. Do not substitute the final
    # gate value for a full source history, or treat an invalid read as zero.
    shutdown = [x for x in mmio if x['write'] and x['address'] in
                (0xb0000140, 0xb00001a4, 0xb00001a8)]
    reset = next(x for x in shutdown if x['address'] == 0xb0000140 and x['value'] == 2)
    assert any(x['address'] == 0xb0000140 and x['value'] == 0 and x['step'] < reset['step']
               for x in shutdown)
    assert any(x['address'] == 0xb00001a4 and x['value'] == 0x1120 and x['step'] < reset['step']
               for x in shutdown)
    assert s['usbmode'][0]['known'] and s['usbmode'][0]['value'] == 0
    gate_writes = [x for x in mmio if x['write'] and reset['step'] < x['step'] < fault['step']
                   and x['address'] in (0x900b0018, 0x900b0020)]
    last18 = [x for x in gate_writes if x['address'] == 0x900b0018][-1]
    last20 = [x for x in gate_writes if x['address'] == 0x900b0020][-1]
    assert last18['value'] == fault['gate18'] and last20['value'] == fault['gate20']
    assert fault['gate18'] & 0x20 and fault['gate20'] & 0x404 == 0x404
    return dict(schema='si34-wfi-vbus-native-Off-review/1', passed=True,
                reviewer=pin(__file__), build=pin(model/'build.json'), tests=pin(base/'wfi-vbus-component-r1/RESULT.json'),
                original_IRQ_code_reference=pin(native), original_SRAM_source_reference=pin(old_power),
                original_Off_code_reference=pin(closure),
                runs=runs, cold_sampled_state_equal=state_equal,
                cold_instruction_count_equal=True, cold_frame_equal=True, cold_NAND_equal=True,
                strict_Off_entry_observed=True, strict_gated_OTG_failure_preserved=True,
                MMIO_trace_complete=True, MMIO_count=len(mmio), DMA_accesses=0, DDR_accesses=0,
                actual_USB_shutdown_writes=shutdown, actual_gate_writes_after_USB_reset=gate_writes,
                existing_ID_input_retained=s['usb_device']['otg_status'] & 0x100,
                last_gate_writes=[last18,last20], invalid_OTG_read=fault,
                model_gate_policy_changed=False, pending_IRQ_cleared=False,
                failed_state_continued=False, failure_snapshot_resume_qualified=False,
                deep_sleep_qualified=False, physical_execution=False,
                limits=['Cold compared CPU/RAM/SRAM/keypad/misc fields are not every device state',
                        'VBUS is an existing bounded model input, not a physical cable/electrical proof',
                        'Several SRAM watches are interior instructions, not every runtime leaf entry',
                        'The earliest unsupported OTG read stopped execution; DMA, DDR, deep WFI and wake remain unexecuted'])


if __name__ == '__main__':
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--workspace', required=True, type=Path)
    ap.add_argument('--output', required=True, type=Path)
    a = ap.parse_args()
    assert not a.output.exists()
    r = review(a.workspace.resolve()); save(a.output, r)
    print(json.dumps({k:r[k]for k in ('passed','cold_instruction_count_equal','strict_Off_entry_observed',
                                     'strict_gated_OTG_failure_preserved','MMIO_count','deep_sleep_qualified')}))
