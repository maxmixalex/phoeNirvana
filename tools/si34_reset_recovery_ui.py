#!/usr/bin/env python3
"""Normal key/touch UI continuation after a fresh reset experiment.

Only a clean independently cold-booted endpoint, a freshly verified CPU-only
reset endpoint, or this runner's own clean endpoint can be resumed. The
interrupted CPU/RAM snapshot is never an ordinary UI input.
No installer, USB, payload, memory, flag, entry or PC intervention is provided.
This isolated test record does not extend ordinary model admission.
"""
import argparse
import json
from pathlib import Path
import shutil
from types import SimpleNamespace

from run_si2_ui_step import compile_plan
from si34_lifecycle_stock import apply_delta
from si34_reset_integrated_baseline import source_record
from si34_reset_run import plan, execute, pin
from validate_si34_usb_cable_model import check, exact
from verify_si3_resident_physical_service import media_completion


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('parent','ui','output'):p.add_argument('--'+n,type=Path,required=True)
    p.add_argument('--execute',action='store_true')
    a=p.parse_args();parent=json.loads(a.parent.read_text())
    exact(parent['request']);prior=json.loads(Path(parent['request']['path']).read_text())
    if parent['schema']=='si34-CPU-reset-descriptor-result/1':
        check(parent['action']=='cpu-only' and parent['boundary']=='descriptor_synced_before_replay' and
              parent['boundary_contract_passed'] and all(parent['boundary_checks'].values()) and
              parent['named_action_completed'] and parent['actual_Boot1_Boot2_stock_entry_reached'] and
              parent['final_guest_segment_clean'] and parent['source_inputs_unchanged'] and
              parent['new_guest_instructions_before_cpu_reset']==0 and parent['paused_and_resumed_boundary'],
              'fresh actual descriptor CPU-reset boundary required')
        exact(parent['segment']);exact(parent['analysis'])
        execution=json.loads(Path(parent['segment']['path']).read_text());exact(execution['plan'])
        reset_plan=json.loads(Path(execution['plan']['path']).read_text())
        check(execution['capture_complete'] and execution['normal_guest_segment_clean'] and
              reset_plan['action']=='cpu-only' and reset_plan['trigger']=='step' and reset_plan['trigger_value']==0 and
              reset_plan['cpu_state_from_snapshot'] and not reset_plan['raw_payload_intervention'] and
              not reset_plan['cold_boot1_start'],'CPU reset execution/plan differs')
        transition=prior['source_record'];roles=prior['roles'];pair=parent['final_pair']
        last=execution['phases'][-1]
        check(last['observation']['phase']=='final' and pair==dict(snapshot=last['snapshot'],NAND=last['media']) and
              reset_plan['input_roles']['snapshot']==parent['interrupted_pair']['snapshot'] and
              reset_plan['input_roles']['nand']==parent['interrupted_pair']['NAND'],
              'CPU reset continuation does not match the actual final phase')
        check(pair['snapshot']!=parent['interrupted_pair']['snapshot'],'interrupted snapshot is ineligible')
    elif parent['schema']=='si34-reset-save-cut/1':
        check(parent['model_action_completed'] and parent['final_guest_segment_clean'] and
              parent['original_Boot1_Boot2_stock_entries_observed'] and
              parent['cold_process_inherits_committed_NAND_only'] and parent['input_files_unchanged'],
              'clean independent cold Boot1 endpoint required')
        exact(prior['original_request'])
        origin=json.loads(Path(prior['original_request']['path']).read_text())
        transition=origin['source_record'];roles=origin['inputs']
        pair=parent['final_pair']
        check(pair['snapshot']!=parent['interrupted_pair']['snapshot'],'interrupted snapshot is ineligible')
    else:
        check(parent['schema']=='si34-reset-recovery-UI/1' and parent['clean_test_segment'] and
              parent['source_inputs_unchanged'] and not parent['physical_hardware'], 'clean test UI parent required')
        transition=prior['source_record'];roles=prior['roles'];pair=parent['final_pair']
    check(source_record(Path(transition['accepted_source_root']),Path(transition['fresh_build']['path']).parent)==transition,
          'fresh reset model source changed')
    for ref in pair.values():exact(ref)
    for k in ('boot1','fixed_time','candidate','payload'):exact(roles[k])
    ui=json.loads(a.ui.read_text())
    check(set(ui)<=set(('seconds','events','frames','touch','watch_pc','intent','purpose')),
          'unsupported UI intervention')
    check(type(ui['seconds'])is int and 1<=ui['seconds']<=90,'bounded duration required')
    keys=compile_plan(ui);touch=ui.get('touch',[]);watches=ui.get('watch_pc',[])
    check(len(watches)<=16 and all(type(x)is int and 0x10000000<=x<0x12000000 and x%4==0 for x in watches),
          'invalid passive PC watches')
    for row in touch:
        check(len(row)==5 and 0<=row[0]<ui['seconds'] and all(0<=x<=1 for x in row[1:3]) and
              all(x in (0,1)for x in row[3:]),'invalid touch')
    out=a.output.resolve();out.mkdir(parents=True,exist_ok=False)
    request=dict(schema='si34-reset-recovery-UI-request/1',parent=pin(a.parent),parent_request=parent['request'],
        source_record=transition,roles=roles,input_pair=pair,ui=pin(a.ui),expanded_keys=keys,
        no_broad_model_admission_change=True,physical_hardware=False,runner=pin(__file__))
    (out/'REQUEST.json').write_text(json.dumps(request,indent=2)+'\n')
    if not a.execute:
        print(json.dumps(dict(request=pin(out/'REQUEST.json'),guest_executed=False)));return
    check(shutil.disk_usage(out).free>=1400*1024*1024,'1400 MiB copy gate')
    child=out/'media.child.raw'
    with Path(pair['NAND']['path']).open('rb') as src,child.open('xb') as dst:shutil.copyfileobj(src,dst,1<<20)
    child.chmod(0o444);pre=pin(child)
    check(pre['sha256']==pair['NAND']['sha256'],'input copy differs')
    source_stat=Path(pair['NAND']['path']).stat();child_stat=child.stat()
    check((source_stat.st_dev,source_stat.st_ino)!=(child_stat.st_dev,child_stat.st_ino),
          'UI execution requires an independent child media inode')
    args=SimpleNamespace(action='none',trigger='none',value=0,occurrence=1,
        binary=Path(transition['to_model']['path']),boot1=Path(roles['boot1']['path']),nand=child,
        fixed_time=Path(roles['fixed_time']['path']),snapshot=Path(pair['snapshot']['path']),payload=None,entry=None,
        guest_us=ui['seconds']*1000000,max_instructions=12000000000,wall_seconds=330,rss_mib=768,
        watch_pc=watches,key=keys)
    segment=out/'segment';invocation=plan(args,segment)
    for key in list(invocation['environment']):
        if key.startswith('PN_SI34_'):del invocation['environment'][key]
    invocation['argv']+=['--snapshot-out',str(segment/'final.snp'),'--frame-dir',str(segment)]
    invocation['argv'][invocation['argv'].index('--watch-pc-limit')+1]='64'
    for row in touch:invocation['argv']+=['--touch-at-us',*map(str,[round(row[0]*1000000),*row[1:]])]
    for seconds in ui.get('frames',[]):
        check(0<seconds<=ui['seconds'],'frame time bound')
        invocation['argv']+=['--frame-at-us',str(round(seconds*1000000))]
    r=execute(invocation,segment);summary=r['summary']or{}
    events=[json.loads(x)for x in (segment/'nand.jsonl').read_text().splitlines()]
    media=media_completion(events,(segment/'final.delta').read_bytes())
    clean=bool(r['normal_guest_segment_clean'] and r['inputs_unchanged'] and not r['forced_stop'] and
        summary.get('machine_resets')==summary.get('scheduler_resets')==0 and
        all(summary['exception_counts'][i]==0 for i in (1,3,4)) and summary['usb_pmu']['fault_count']==0 and
        not summary['usb_actions'] and not summary['usb_actions_started'] and
        all(e['applied']for e in summary['timed_key_events']+summary['timed_touch_events']) and
        media['NAND_audit_complete'] and media['NAND_delta_complete'] and pin(child)==pre)
    final_pair=None
    if clean:
        child.chmod(0o600);apply_delta(child,segment/'final.delta');child.chmod(0o444)
        final_pair=dict(snapshot=pin(segment/'final.snp'),NAND=pin(child))
    unchanged=all(pin(ref['path'])==ref for ref in pair.values()) and pin(a.parent)==request['parent']
    report=dict(schema='si34-reset-recovery-UI/1',request=pin(out/'REQUEST.json'),segment=pin(segment/'result.json'),
        clean_test_segment=clean,source_inputs_unchanged=unchanged,final_pair=final_pair,
        summary=summary,NAND=media,ordinary_UI_visual_outcome='requires observed frames',
        strict_reopen_semantically_verified=False,whole_system_acceptance=False,physical_hardware=False)
    (out/'RESULT.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(result=pin(out/'RESULT.json'),clean=clean,paired=final_pair is not None)))


if __name__=='__main__':main()
