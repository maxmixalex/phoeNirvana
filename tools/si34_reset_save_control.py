#!/usr/bin/env python3
"""Replay one accepted ordinary Save with passive compiled transaction watches.

The existing reset observer captures initial/final state but fires no event.
Every guest snapshot byte must match the accepted Save before its watched
transaction occurrences can select an interruption. This grants no new ordinary
model admission and does not execute a transaction cut.
"""
import argparse
import json
from pathlib import Path
import shutil
from types import SimpleNamespace

from elftools.elf.elffile import ELFFile
from compare_si34_usb_cable_baseline import compare_snapshots
from si34_reset_integrated_baseline import source_record, normalized
from si34_reset_run import plan, execute, pin
from validate_si34_usb_cable_model import check, exact

# These instruction windows were reviewed against the pinned resident's
# pnst_write disassembly and exact captured C. PCs are successful-return paths,
# never the call instruction before the lower completion barrier has returned.
WINDOWS = {
    'payload_synced_before_descriptor': (0x11e035b4, '33ff2fe1000050e3bbffff1a08108de20400a0e122fcffeb', 0x11e035c0),
    'descriptor_synced_before_replay': (0x11e035fc, '33ff2fe1007050e2a9ffff1a08108de20400a0e14bfcffeb', 0x11e03608),
    'replay_synced_before_acknowledgement': (0x11e03610, '4bfcffeb005050e20230a01320308415247084154bffff1a00309de5', 0x11e03628),
}
RESIDENT_ELF = 'b40e869f8c03b1a4cd241e106a719d1abcb55a8eb3bbbc6f42ee574c449f7b00'


def transaction_code(resident_build):
    b = json.loads(resident_build.read_text())
    exact(b['elf'])
    check(b['elf']['sha256'] == RESIDENT_ELF and b['container_format'] == 3,
          'unreviewed transaction ELF or format')
    check(b['captured_sources'], 'resident has no captured sources')
    for source in b['captured_sources']:
        exact(source['saved'])
        check(all(source['saved'][k] == source['original'][k] for k in ('bytes','sha256')),
              'captured resident source identity differs')
    with Path(b['elf']['path']).open('rb') as f:
        elf = ELFFile(f)
        check(elf.elfclass == 32 and elf['e_machine'] == 'EM_ARM', 'resident ABI')
        symbols = {s.name:s for s in elf.get_section_by_name('.symtab').iter_symbols()}
        symbol = symbols['pnst_write']
        check(symbol['st_value'] == 0x11e0333c and symbol['st_size'] == 816, 'transaction symbol differs')
        segment = next(s for s in elf.iter_segments() if s['p_vaddr'] <= symbol['st_value'] < s['p_vaddr'] + s['p_filesz'])
        data = segment.data()
        rows = []
        for label,(start,expected,pc) in WINDOWS.items():
            actual = data[start-segment['p_vaddr']:start-segment['p_vaddr']+len(bytes.fromhex(expected))]
            check(actual.hex() == expected, 'transaction instruction window differs: ' + label)
            rows.append(dict(label=label, window_start=start, bytes_hex=expected, PC=pc))
    return dict(build=pin(resident_build), ELF=b['elf'], function='pnst_write',
                windows=rows, host_PC_observation_only=True)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ('baseline','save-result','save-receipt','resident-build','output'):
        p.add_argument('--'+name,type=Path,required=True)
    p.add_argument('--execute',action='store_true')
    a = p.parse_args()
    baseline = json.loads(a.baseline.read_text())
    check(baseline['passed'] and not baseline['excluded_guest_or_device_state'], 'fresh passive baseline required')
    exact(baseline['plan'])
    bp = json.loads(Path(baseline['plan']['path']).read_text())
    transition = bp['transition']
    check(source_record(Path(transition['accepted_source_root']),Path(transition['fresh_build']['path']).parent) == transition,
          'fresh source identity changed')
    result = json.loads(a.save_result.read_text())
    check(result['model_segment_accepted'] and result['source_inputs_unchanged'] and
          not result['guest_registers_or_PC_changed'] and not result['physical_hardware'], 'accepted Save required')
    exact(result['plan'])
    sp = json.loads(Path(result['plan']['path']).read_text())
    check(sp['phase'] == 'ui' and sp['source_result'] == bp['inputs']['parent_result'] and
          sp['inputs']['model'] == transition['from_model'] and sp['expanded_keys'], 'Save parent/model differs')
    check(sp['expected_USB_actions'] == 0 and not sp['readbacks'] and not sp['document_exports'], 'Save is not key-only')
    receipt = json.loads(a.save_receipt.read_text())
    check(receipt['result'] == pin(a.save_result) and receipt['completed_save_receipt'] and
          receipt['outcome'] == 'completed-native-save-receipt' and not receipt['consistency_issues'] and
          receipt['actual_module_RX_and_hooks_verified'] and not receipt['guest_PC_register_memory_injected'],
          'completed native Save receipt required')
    inputs = dict(bp['inputs'], save_result=pin(a.save_result), save_plan=result['plan'],
                  save_receipt=pin(a.save_receipt), **{'expected_'+k:v for k,v in result['paired_state'].items()})
    for ref in inputs.values():
        exact(ref)
    code = transaction_code(a.resident_build)
    out = a.output.resolve()
    out.mkdir(parents=True,exist_ok=False)
    request = dict(schema='si34-reset-save-control-request/1', baseline=pin(a.baseline),
        inputs=inputs, source_record=transition, code=code, original_keys=sp['expanded_keys'],
        action='none', observer_and_PC_watches_only=True, physical_hardware=False, runner=pin(__file__))
    (out/'REQUEST.json').write_text(json.dumps(request,indent=2)+'\n')
    if not a.execute:
        print(json.dumps(dict(request=pin(out/'REQUEST.json'),guest_executed=False)))
        return
    check(shutil.disk_usage(out).free >= 1800*1024*1024, '1800 MiB free space required before capture')
    child = out/'media.input.raw'
    with Path(inputs['NAND']['path']).open('rb') as src,child.open('xb') as dst:
        shutil.copyfileobj(src,dst,1<<20)
    child.chmod(0o444)
    check(pin(child)['sha256'] == inputs['NAND']['sha256'], 'independent input copy differs')
    args = SimpleNamespace(action='none',trigger='none',value=0,occurrence=1,
        binary=Path(transition['to_model']['path']),boot1=Path(inputs['boot1']['path']),nand=child,
        fixed_time=Path(inputs['fixed_time']['path']),snapshot=Path(inputs['snapshot']['path']),
        payload=None,entry=None,guest_us=sp['UI']['seconds']*1000000,max_instructions=12000000000,
        wall_seconds=330,rss_mib=768,watch_pc=[x['PC'] for x in code['windows']],key=sp['expanded_keys'])
    segment = out/'segment'
    invocation = plan(args,segment)
    invocation['argv'][invocation['argv'].index('--watch-pc-limit')+1] = '4096'
    r = execute(invocation,segment)
    check(r['capture_complete'] and r['normal_guest_segment_clean'] and
          [x['observation']['phase'] for x in r['phases']] == ['initial','final'], 'passive control failed')
    final = r['phases'][-1]
    old_pair = dict(snapshot=result['paired_state']['snapshot'],media=result['paired_state']['NAND'],
                    model=transition['from_model'])
    new_pair = dict(snapshot=final['snapshot'],media=pin(child),model=transition['to_model'])
    comparison = compare_snapshots(old_pair,new_pair)
    old_summary,new_summary = normalized(result['summary']),normalized(r['summary'])
    old_summary.pop('pc_watches',None);new_summary.pop('pc_watches',None)
    equality = dict(snapshot=comparison['equal'], summary=old_summary==new_summary,
        NAND=final['media']['sha256']==result['paired_state']['NAND']['sha256'])
    trace = [json.loads(x) for x in (segment/'trace.jsonl').read_text().splitlines()]
    enter = [x for x in trace if x['kind']=='guest-time-key-event' and x['requested_ns']==19000000000]
    check(len(enter)==1 and enter[0]['pressed'], 'Save confirmation key boundary missing')
    after_enter = [x for x in trace if x['kind']=='pc-watch' and x['step']>enter[0]['step']]
    checks = r['summary']['pc_watches']
    check(all(x['hits']==x['records'] and 0<x['hits']<=4096 for x in checks), 'transaction trace truncated')
    report = dict(schema='si34-reset-save-control/1',request=pin(out/'REQUEST.json'),
        segment=pin(segment/'result.json'),equality=equality,full_snapshot_comparison=comparison,
        passed=all(equality.values()),original_Save_confirmation=enter[0],
        transaction_watches=checks,transactions_after_confirmation=after_enter,
        input_files_unchanged=all(pin(ref['path'])==ref for ref in inputs.values()),
        interrupted_transactions_tested=False,whole_system_acceptance=False,physical_hardware=False)
    (out/'RESULT.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(result=pin(out/'RESULT.json'),passed=report['passed'],watches=checks)))
    check(report['passed'] and report['input_files_unchanged'],'passive Save control differs')


if __name__=='__main__':
    main()
