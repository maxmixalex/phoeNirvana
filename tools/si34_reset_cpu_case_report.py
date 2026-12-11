#!/usr/bin/env python3
"""Preserve the descriptor CPU-reset UI stall and separate native file check."""
import argparse
import json
from pathlib import Path

from report_si34_return_inventory import diff
from si34_reset_integrated_baseline import source_record
from si34_reset_inventory_compare import inventory, CONTAINER
from si34_reset_run import pin
from validate_si34_usb_cable_model import check, exact


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('case','baseline','before','after','keypad','output'):
        p.add_argument('--'+name,type=Path,required=True)
    p.add_argument('--ui',type=Path,action='append',required=True)
    a=p.parse_args();case=json.loads(a.case.read_text());exact(case['request'])
    check(case['boundary_contract_passed'] and all(case['boundary_checks'].values()) and
          case['actual_Boot1_Boot2_stock_entry_reached'] and case['final_guest_segment_clean'] and
          case['new_guest_instructions_before_cpu_reset']==0,'fresh CPU-only boundary not qualified')
    request=json.loads(Path(case['request']['path']).read_text());transition=request['source_record']
    check(source_record(Path(transition['accepted_source_root']),Path(transition['fresh_build']['path']).parent)==transition,
          'complete fresh model source differs')
    baseline=json.loads(a.baseline.read_text());exact(baseline['plan'])
    bp=json.loads(Path(baseline['plan']['path']).read_text())
    check(baseline['passed'] and bp['transition']==transition,'different baseline model')
    before,br=inventory(a.before,bp['inputs']['NAND'],transition['to_model'])
    exact(case['segment']);first=json.loads(Path(case['segment']['path']).read_text())
    rows=[dict(result=pin(a.case),segment=case['segment'],summary=first['summary'],
        final_frame=pin(Path(case['segment']['path']).parent/'frame.ppm'))]
    parent=a.case;pair=case['final_pair']
    for path in a.ui:
        ui=json.loads(path.read_text());exact(ui['request']);exact(ui['segment'])
        ur=json.loads(Path(ui['request']['path']).read_text())
        check(ur['parent']==pin(parent) and ur['input_pair']==pair and ui['clean_test_segment'] and
              ui['source_inputs_unchanged'] and ui['NAND']['NAND_audit_complete'] and
              ui['NAND']['NAND_delta_complete'] and ui['NAND']['NAND_mutation_intents']==0 and
              ui['NAND']['NAND_mutation_completions']==0,'UI wait/Home evidence differs')
        check(all(ui['final_pair']['NAND'][k]==case['final_pair']['NAND'][k]for k in('bytes','sha256')),
              'observed UI media changed')
        rows.append(dict(result=pin(path),segment=ui['segment'],summary=ui['summary'],
            final_frame=pin(Path(ui['segment']['path']).parent/'frame.ppm')))
        parent=path;pair=ui['final_pair']
    check(len(rows)==3 and rows[1]['summary']['timed_key_events']==[],'expected one wait and Home response')
    keys=rows[2]['summary']['timed_key_events']
    check(len(keys)==2 and all(x['applied']and x['row']==0 and x['col']==9 for x in keys)and
          keys[0]['pressed']and not keys[1]['pressed'],'ordinary Home down/up not delivered')
    check(all(x['summary']['interrupt_state']['active']==0x10000 and
          x['summary']['interrupt_state']['cpu_pending']==0x80 and
          x['summary']['exception_counts'][6]>100000 for x in rows),'reported continuing keypad IRQ differs')
    after,ar=inventory(a.after,pair['NAND'],transition['to_model'])
    changes=diff(before,after)
    unrelated=diff([x for x in before if x['path']!=CONTAINER],[x for x in after if x['path']!=CONTAINER])
    containers=[[x for x in data if x['path']==CONTAINER]for data in(before,after)]
    check(all(len(x)==1 for x in containers)and containers[0][0]['bytes']==containers[1][0]['bytes'],
          'complete container absent or resized')
    keypad=json.loads(a.keypad.read_text())
    check(keypad['case']==pin(a.case) and keypad['observation_only'] and
          not keypad['model_or_snapshot_mutated'],'keypad report belongs to a different case')
    report=dict(schema='si34-descriptor-CPU-only-reset-case/1',case=pin(a.case),baseline=pin(a.baseline),
        boundary_semantics_passed=True,actual_original_Boot1_Boot2_and_stock_code_reached=True,
        execution_paused_and_resumed_at_real_Save_boundary=True,next_original_instruction_executed_before_reset=False,
        stock_UI_ready_observed=False,ordinary_Launcher_reached=False,strict_container_reopen_executed=False,
        guest_seconds_observed_after_reset=98,observed_final_frames='Original stock busy image at 60s, 90s, and after one Home down/up at 98s',
        observation_basis='Direct frame inspection; no automated image classifier or assumption of Home readiness',
        segments=[dict(result=x['result'],segment=x['segment'],final_frame=x['final_frame'],
            PC=x['summary']['pc'],IRQ_exceptions=x['summary']['exception_counts'][6],
            interrupt_state=x['summary']['interrupt_state'],keys=x['summary']['timed_key_events'])for x in rows],
        keypad_observation=pin(a.keypad),before_inventory=br,after_inventory=ar,
        all_outer_differences=changes,unrelated_outer_differences=unrelated,
        all_unrelated_outer_entries_and_contents_equal=not any(unrelated.values()),
        full_container_before=containers[0][0],full_container_after=containers[1][0],
        full_container_equal=containers[0]==containers[1],
        file_check_is_independent_readonly_native_component_not_completed_UI_recovery=True,
        overall_Save_reset_Launcher_recovery_passed=False,
        unresolved='CPU-only preserves peripheral state; continuing keypad IRQ and busy UI block the ordinary Launcher recovery observation',
        prior_idle_or_cold_success_used_to_claim_this_case_passed=False,
        model_semantics_changed=False,physical_hardware=False,physical_RESET_equivalence=False,
        whole_system_acceptance=False,tool=pin(__file__))
    with a.output.open('x')as f:f.write(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(report=pin(a.output),case_passed=False,outer_unrelated_equal=not any(unrelated.values()),
        entries=len(after),files=ar['files'],container=containers[1][0])))


if __name__=='__main__':main()
