#!/usr/bin/env python3
"""Interrupt an actually observed ordinary Save transaction at a C boundary.

Each case replays the original ordinary keys from an independent accepted Home
pair. The selected PC/occurrence must have been observed in a full-state equal
passive Save control. Model cut discards the process and starts Boot1 with only
captured committed NAND; it never resumes a cut CPU/RAM snapshot.
"""
import argparse
import json
from pathlib import Path
import shutil
import struct
from types import SimpleNamespace

from si34_reset_integrated_baseline import source_record
from si34_reset_save_control import transaction_code, WINDOWS
from si34_reset_run import plan, execute, pin
from si34_reset_analyze import analyze
from validate_si34_usb_cable_model import check, exact
from verify_si2_runtime_state import Snapshot


def transaction_state(phase, expected):
    observed = phase['observation']
    check(observed['pc'] == expected['pc'] and observed['instructions'] == expected['step'] and
          observed['registers'] == expected['registers'] and observed['ttbr'] == expected['ttbr'],
          'actual cut does not match the observed transaction instruction')
    check(not observed['inside_device_handler'], 'C boundary unexpectedly inside MMIO')
    s = Snapshot(phase['snapshot']['path'],dict(nand=4232,arm=204,cpu_events=4))
    translations = []
    def read(va, count):
        check((va&4095)+count<=4096,'boundary read crosses private page')
        l1a=(observed['ttbr']&~0x3fff)+(va>>20)*4
        l1=struct.unpack('<I',s.physical(l1a,4))[0]
        check(l1&3==1,'unexpected private L1 descriptor')
        l2a=(l1&~0x3ff)+((va>>12)&255)*4
        l2=struct.unpack('<I',s.physical(l2a,4))[0]
        check(l2&3==2,'unexpected private L2 descriptor')
        pa=(l2&~4095)|(va&4095)
        translations.append(dict(va=va,bytes=count,l1_address=l1a,l1=l1,l2_address=l2a,l2=l2,physical=pa))
        return s.physical(pa,count)
    context=read(observed['registers'][4],72)
    pending=read(observed['registers'][13]+8,32)
    words=struct.unpack('<18I',context)
    generation,slot,operation,lba,count,crc,txid_lo,txid_hi=struct.unpack('<8I',pending)
    txid=txid_lo|(txid_hi<<32)
    check(words[8:10]==(1,1) and generation==words[10]+1 and slot==(words[11]^1) and
          operation==1 and 1<=count<=4 and txid==(words[16]|words[17]<<32)+1,
          'actual resident context is not the expected active next transaction')
    s.finish()
    return dict(context_address=observed['registers'][4],context_words=list(words),
        pending_record=dict(generation=generation,slot=slot,operation=operation,LBA=lba,sectors=count,
                            payload_crc32=crc,txid=txid),actual_private_page_walks=translations,
        all_selected_CPU_registers_and_instruction_step_equal_control=True,
        model_completed_NAND_commands=observed['nand_mutation_ordinal'])


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--control',type=Path,required=True)
    p.add_argument('--boundary',choices=tuple(WINDOWS),required=True)
    p.add_argument('--action',choices=('cpu-only','whole-model','power-cycle-model'),required=True)
    p.add_argument('--output',type=Path,required=True)
    p.add_argument('--execute',action='store_true')
    a=p.parse_args()
    control=json.loads(a.control.read_text())
    check(control['schema']=='si34-reset-save-control/1' and control['passed'] and
          control['input_files_unchanged'] and all(control['equality'].values()),'equal passive Save control required')
    exact(control['request']);exact(control['segment'])
    request=json.loads(Path(control['request']['path']).read_text());transition=request['source_record']
    check(source_record(Path(transition['accepted_source_root']),Path(transition['fresh_build']['path']).parent)==transition,
          'fresh model source changed')
    code=transaction_code(Path(request['code']['build']['path']))
    check(code==request['code'],'transaction code changed')
    inputs=request['inputs']
    for ref in inputs.values():exact(ref)
    pc=WINDOWS[a.boundary][2]
    expected=next(x for x in control['transactions_after_confirmation'] if x['pc']==pc)
    check(expected['hit']>0 and expected['registers'][0]==0,'no successful transaction boundary')
    out=a.output.resolve();out.mkdir(parents=True,exist_ok=False)
    case=dict(schema='si34-reset-save-cut-request/1',control=pin(a.control),original_request=control['request'],
        action=a.action,boundary=a.boundary,selected_actual_instruction=expected,
        original_keys=request['original_keys'],model=transition['to_model'],inputs=inputs,
        trigger='pc',occurrence=expected['hit'],physical_hardware=False,
        electrical_partial_program_or_erase_modeled=False,runner=pin(__file__))
    (out/'REQUEST.json').write_text(json.dumps(case,indent=2)+'\n')
    if not a.execute:
        print(json.dumps(dict(request=pin(out/'REQUEST.json'),guest_executed=False)));return
    check(shutil.disk_usage(out).free>=2200*1024*1024,'2200 MiB free space required before cut captures')
    child=out/'media.input.raw'
    with Path(inputs['NAND']['path']).open('rb') as src,child.open('xb') as dst:shutil.copyfileobj(src,dst,1<<20)
    child.chmod(0o444);check(pin(child)['sha256']==inputs['NAND']['sha256'],'input copy differs')
    args=SimpleNamespace(action=a.action,trigger='pc',value=pc,occurrence=expected['hit'],
        binary=Path(transition['to_model']['path']),boot1=Path(inputs['boot1']['path']),nand=child,
        fixed_time=Path(inputs['fixed_time']['path']),snapshot=Path(inputs['snapshot']['path']),
        payload=None,entry=None,guest_us=80000000,max_instructions=12000000000,
        wall_seconds=360,rss_mib=768,watch_pc=[0,0x11800000,0x10000000],key=request['original_keys'])
    first_dir=out/'segment-0';first=execute(plan(args,first_dir),first_dir)
    dirs=[first_dir];segments=[first]
    before=next(x for x in first['phases'] if x['observation']['phase']=='before-event')
    active=transaction_state(before,expected)
    if a.action=='power-cycle-model' and first['capture_complete']:
        frozen=Path(before['media']['path']);frozen.chmod(0o444)
        args.guest_us=60000000
        second_dir=out/'segment-1-cold-boot1'
        second=execute(plan(args,second_dir,action='none',trigger='none',nand=frozen,cold=True),second_dir)
        dirs.append(second_dir);segments.append(second)
    reports=[]
    for i,d in enumerate(dirs):
        path=out/('ANALYSIS-'+str(i)+'.json');analyze(d,path);reports.append(pin(path))
    last=segments[-1];watches=(last['summary']or{}).get('pc_watches',[])
    boot=all(any(w['pc']==pc and w['hits']for w in watches)for pc in (0,0x11800000,0x10000000))
    final=last['phases'][-1]
    result=dict(schema='si34-reset-save-cut/1',request=pin(out/'REQUEST.json'),action=a.action,
        boundary=a.boundary,actual_transaction=active,segments=[pin(d/'result.json')for d in dirs],
        analyses=reports,model_action_completed=first['capture_complete'],
        original_Boot1_Boot2_stock_entries_observed=boot,final_guest_segment_clean=last['normal_guest_segment_clean'],
        cold_process_inherits_committed_NAND_only=a.action=='power-cycle-model' and len(dirs)==2,
        input_files_unchanged=all(pin(r['path'])==r for r in inputs.values()),
        interrupted_pair=dict(snapshot=before['snapshot'],NAND=before['media']),
        final_pair=dict(snapshot=final['snapshot'],NAND=final['media']),
        strict_container_reopen_not_yet_tested=True,complete_file_comparison_pending=True,
        physical_hardware=False,physical_power_loss_equivalence=False,whole_system_acceptance=False)
    (out/'RESULT.json').write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps(dict(result=pin(out/'RESULT.json'),action_completed=result['model_action_completed'],
        boot=boot,clean=result['final_guest_segment_clean'],transaction=active['pending_record'])))


if __name__=='__main__':main()
