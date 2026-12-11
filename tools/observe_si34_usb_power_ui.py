#!/usr/bin/env python3
"""Read the frozen ordinary power runs; retain the failed Off boundary.

No guest execution, media materialization, MMIO, patching or resume occurs.
This observer establishes native branch selection and the exact failure site;
it does not grant standby, deep-sleep, physical-time or hardware qualification.
"""
import argparse
import json
from pathlib import Path
import struct

from audit_si34_power_paths import CM24, STOCK31, code, u32
from si34_native_return_observe import native_locale
from si34_usb_cable_profile import pin
from validate_si34_usb_cable_model import check, exact


NAMES = {
    0x10105ef0: 'UserOff', 0x10105550: 'WhichOff', 0x10105e68: 'Off',
    0x10105a88: 'DisplayOffUSB', 0x10107584: 'Off_backend',
    0x10107218: 'Off_memory_record_path', 0x10104ba8: 'final_Off_request_wrapper',
    0x10002480: 'PMU_request_3ed', 0x100024a0: 'PMU_3ed_return',
    0x10002158: 'PMU_request_401', 0x10002178: 'PMU_401_return',
    0x10001df8: 'class15_lookup', 0x100754c4: 'null_device_return',
    0x10105978: 'WakeupDisplay', 0x10105f40: 'Active',
    0x10105bc0: 'native_UI_quiesce', 0x10001f5c: 'ordinary_idle_WFI',
}
RANGES = {
    'off_record_header': (0x10107188, 0x10107218),
    'off_record_dispatch': (0x10107218, 0x101072d0),
    'final_power_request': (0x10104b64, 0x10104be4),
    'PMU_class_lookup': (0x10001df8, 0x10001e24),
    'PMU_request_3ed_and_return': (0x10002480, 0x100024ac),
    'PMU_request_401_and_return': (0x10002158, 0x10002184),
    'null_device_dispatch': (0x100754b0, 0x10075500),
    'actual_idle_WFI': (0x10001f58, 0x10001f64),
}


def read_run(path):
    r = json.loads(path.read_text()); exact(r['plan'])
    p = json.loads(Path(r['plan']['path']).read_text())
    check(r['schema'] == 'si34-same-candidate-power-UI-run/1' and
          r['inputs'] == p['inputs'] and r['model'] == p['model'], 'run/plan mismatch')
    for row in [*r['inputs'].values(), *r['outputs'].values(), r['model']]:
        exact(row)
    check(r['source_inputs_unchanged'] and r['child_unchanged_during_guest'] and
          r['ordered_NAND_commits'] and r['CP15_coverage']['passed'] and
          not r['guest_state_injection'] and not r['host_Reset_requested'] and
          not r['physical_hardware'] and not r['observation_errors'], 'scope or retention differs')
    s = r['summary']
    check(not s['machine_resets'] and not s['scheduler_resets'] and
          not s['usb_vbus_events'] and not s['usb_actions'] and not s['usb_actions_started'] and
          not s['timed_touch_events'] and not any(s['fault_state'].values()) and
          not any(s['exception_counts'][i] for i in (1, 3, 4)), 'unexpected execution effect')
    records = []
    for line in Path(r['outputs']['trace.jsonl']['path']).open():
        e = json.loads(line)
        if e['kind'] in ('pc-watch', 'bad-access', 'power-state'):
            records.append(e)
    watches = {e['pc']: e for e in s['pc_watches']}
    pcs = [e for e in records if e['kind'] == 'pc-watch']
    for address, watch in watches.items():
        check(sum(e['pc'] == address for e in pcs) == watch['records'], 'trace count differs')
    return r, p, records, watches


def compact(r, records, watches):
    s = r['summary']
    frames = []
    for name, row in sorted(r['outputs'].items()):
        if name.startswith(('frame-', 'sample-')) and name.endswith('.json'):
            data = json.loads(Path(row['path']).read_text())
            frames.append(dict(metadata=row, values={k: data[k] for k in
                ('requested_ns', 'guest_elapsed_ns', 'instructions', 'pc', 'lcd_control',
                 'exception_counts', 'scheduler_event_counts', 'power_state') if k in data}))
    selected = [dict(e, native_name=NAMES[e['pc']]) for e in records
        if e['kind'] == 'pc-watch' and e['pc'] in NAMES and e['pc'] != 0x10001f5c]
    return dict(condition=r['condition'], model_segment_clean=r['model_segment_clean'],
        stop_reason=s['stop_reason'], guest_elapsed_ns=s['guest_elapsed_ns'], instructions=s['instructions'],
        final_power=s['power_state'], power_changes=[e for e in records if e['kind'] == 'power-state'],
        native_call_records=selected, watches=[dict(v, native_name=NAMES.get(a),
            complete=v['hits'] == v['records']) for a, v in watches.items()],
        frames=frames, key_events=s['timed_key_events'],
        before={k:r['before'][k] for k in ('power', 'resident', 'gateway')},
        observations={name:{k:state[k] for k in ('actual_CPU', 'power', 'resident', 'physical_stats',
            'gateway', 'tail_canary_ok', 'DDR_SHA256')} for name,state in r['observations'].items()},
        immutable_RX_pages_retained=r['immutable_resident_code_retained'],
        sync_count_increase=r['observations']['final']['resident']['syncs']-r['before']['resident']['syncs'],
        NAND_intents=r['NAND_intents'], NAND_commits=r['NAND_commits'],
        ordered_commits=r['ordered_NAND_commits'], source_inputs_unchanged=True,
        final_snapshot=r['outputs']['final.snp'], final_media=r['outputs']['media.child.raw'],
        intermediate_samples_not_execution_qualified=True,
        exact_whole_mutable_DDR_retention_not_claimed=True)


def observe(off_path, control_path, stock_path, model_source, output):
    off, op, oe, ow = read_run(off_path)
    control, cp, ce, cw = read_run(control_path)
    check(off['condition'] == 'unplugged' and control['condition'] == 'powered', 'conditions differ')
    check(off['model'] == control['model'] and op['UI'] == cp['UI'], 'model/UI differs')
    for key in ('candidate', 'payload', 'launcher_build', 'runtime', 'raw', 'drop_result', 'drop_chain'):
        check(off['inputs'][key] == control['inputs'][key], 'candidate or lineage differs: '+key)
    raw = Path(off['inputs']['raw']['path']).read_bytes()
    check(pin(off['inputs']['raw']['path'])['sha256'] == CM24 and pin(stock_path)['sha256'] == STOCK31,
          'native source identity differs')
    check(not off['model_segment_clean'] and off['summary']['stop_reason'] == 'bad-access' and
          off['summary']['unsupported_accesses'] == 1 and control['model_segment_clean'], 'original outcome changed')
    bad = [e for e in oe if e['kind'] == 'bad-access']
    check(len(bad) == 1 and (bad[0]['pc'],bad[0]['address'],bad[0]['width'],bad[0]['write']) ==
          (0x101071a8,0x90120028,4,False), 'failure is not the observed DDR-controller access')
    check(u32(raw,0x10107200) == 0x90120000 and u32(raw,0x10001cf0) == 0x90140000,
          'DDR and PMU literals changed')
    for address in (0x10105ef0,0x10105550,0x10105e68,0x10107584,0x10107218):
        check(ow[address]['hits'] == ow[address]['records'] == 1, 'Off path incomplete')
    for address in (0x10105a88,0x10105978,0x10105f40):
        check(cw[address]['hits'] == cw[address]['records'] == 1, 'display wake path incomplete')
    check(cw[0x10105e68]['hits'] == ow[0x10002158]['hits'] == 0, 'unexpected deeper branch')
    returns=[e for e in oe if e['kind']=='pc-watch' and e['pc']==0x100024a0]
    check(len(returns)==2 and all(e['registers'][0]==0xfffffffc for e in returns),'PMU return values changed')
    check(off['observations']['final']['power']['power_state']==9 and
          [control['observations'][n]['power']['power_state'] for n in ('sample-000','sample-001','final')]==[12,1,1],
          'actual native state differs')
    check(all(off['summary']['timed_key_events'][i]['applied'] for i in range(4)) and
          not any(e['applied'] for e in off['summary']['timed_key_events'][4:]), 'failed Off input prefix differs')
    check(all(e['applied'] for e in control['summary']['timed_key_events']), 'control has pending keys')
    memory, _ = native_locale(dict(paired_state=dict(snapshot=off['outputs']['final.snp']),summary=off['summary']),raw)
    check(memory.pa(0x90120028)==0x90120028 and memory.u32(0x113cee20)==0, 'actual MMU/class15 state differs')
    native=code(raw,RANGES,memory)
    check(struct.unpack_from('<I',raw,0x1f5c)[0]==0xee070f90,'idle is not the actual CP15 WFI')
    ms=model_source.read_text()
    check('/* 90120000: FTDDR3030 */' in ms and '/* 90140000 */' in ms,'original model source labels differ')
    stock=stock_path.read_bytes()
    slots={'+0x00':0x100b6eac,'+0x04':0x100b6dc8,'+0x08':0x100b6f00,
        '+0x0c':0x100b6f0c,'+0x10':0x100b6f2c,'+0x14':0x100b6fa8}
    check([u32(stock,a) for a in range(0x100b6744,0x100b6760,4)]==
          [0x100b6db4,0x100b6fa8,0x100b6dc8,0x100b6eac,0x100b6f00,0x100b6f0c,0x100b6f2c],
          'stock relocation table literals differ')
    report=dict(schema='si34-same-candidate-native-power-observation/1',
        observer=pin(__file__),runs=dict(unplugged=pin(off_path),powered=pin(control_path)),
        same_model=off['model'],same_candidate=off['inputs']['candidate'],same_payload=off['inputs']['payload'],
        same_UI=op['UI'],parents_identical=False,
        parent_relation='Unplugged is the six-second accepted VBUS-fall child; powered is its original third-Launcher parent. Native storage and CPU state evolved during the fall.',
        findings=dict(display_off_and_normal_wake_observed=True,
            unplugged_native_Off_entered=True,unplugged_wake_not_reached=True,
            exact_failure=dict(**bad[0],pc_hex=hex(bad[0]['pc']),address_hex=hex(bad[0]['address']),
                literal_address=0x10107200,literal_value=0x90120000,actual_identity_translation=True,
                model_source_name='FTDDR3030',separate_Aladdin_PMU_window=0x90140000),
            prior_manual_90140028_transcription_corrected=True,
            PMU_3ed_two_returns_signed=[-4,-4],final_PMU_401_not_reached=True,
            native_Class15_cached_handle=0,Off_record_path_has_CXII_DDR_dependency=True,
            no_failed_snapshot_continuation=True),
        unplugged=compact(off,oe,ow),powered=compact(control,ce,cw),
        actual_native_source=native,model_source=pin(model_source),stock31_source=pin(stock_path),
        stock31_relocation=dict(table=0x10b0c898,source_block=0x100b6db4,slots=slots,
            source=code(stock,{'table_constructor':(0x100b6680,0x100b6760),
                'low_power_and_clock_leaves':(0x100b6dc8,0x100b71a0)}),
            slot_14_changes_clocks_with_temporary_SDRAM_pause_not_standalone_sleep=True,
            low_power_leaves_not_executed_by_observer=True),
        visual_review=dict(control_6s='Retained Chinese Home framebuffer; LCD control determines display-off, not pixel color.',
            control_9_5s='Chinese Home after ordinary On input.',control_final='Chinese scratchpad displays 7·6 = 42.',
            off_final='Retained Chinese Home framebuffer at failed Off boundary.'),
        qualifications=dict(whole_Off_wake_cycle=False,deep_sleep=False,CM_power_backend=False,
            physical_power_or_time=False,physical_hardware=False),
        observation_complete=True,failed_Off_result_preserved=True,guest_executed_by_observer=False)
    output.parent.mkdir(parents=True,exist_ok=True)
    check(not output.exists(),'report already exists')
    output.write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(report=pin(output),Off_passed=False,powered_display_wake_observed=True)))


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('off','control','stock31','model-source','output'):
        p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args();observe(a.off,a.control,a.stock31,a.model_source,a.output)


if __name__=='__main__':main()
