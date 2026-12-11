#!/usr/bin/env python3
"""Prepare, but never execute, one independent descriptor whole-model case."""
import argparse
import json
from pathlib import Path
from types import SimpleNamespace

from si34_reset_integrated_baseline import source_record
from si34_reset_run import pin, plan
from validate_si34_usb_cable_model import check, exact


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--cpu-case',type=Path,required=True)
    p.add_argument('--output',type=Path,required=True)
    a=p.parse_args();case=json.loads(a.cpu_case.read_text());exact(case['request'])
    request=json.loads(Path(case['request']['path']).read_text());transition=request['source_record']
    check(case['schema']=='si34-CPU-reset-descriptor-result/1' and case['boundary_contract_passed'] and
          case['boundary']=='descriptor_synced_before_replay','exact prior boundary provenance required')
    check(source_record(Path(transition['accepted_source_root']),Path(transition['fresh_build']['path']).parent)==transition,
          'fresh model or complete source differs')
    pair=case['interrupted_pair']
    for ref in pair.values():exact(ref)
    check(pair['snapshot']==request['original_boundary']['snapshot'] and
          all(pair['NAND'][k]==request['original_boundary']['media'][k]for k in('bytes','sha256')),
          'must start from the original actual Save boundary, not CPU-reset final state')
    check(not Path(pair['NAND']['path']).stat().st_mode&0o222,'source boundary NAND must be read-only')
    roles=request['roles']
    for ref in roles.values():exact(ref)
    out=a.output.resolve();out.mkdir(parents=True,exist_ok=False)
    future=out/'future-execution';child=future/'media.input.raw';segment=future/'segment'
    args=SimpleNamespace(action='whole-model',trigger='step',value=0,occurrence=1,
        binary=Path(transition['to_model']['path']),boot1=Path(roles['boot1']['path']),
        nand=Path(pair['NAND']['path']),snapshot=Path(pair['snapshot']['path']),
        fixed_time=Path(roles['fixed_time']['path']),payload=None,entry=None,
        guest_us=60000000,max_instructions=4000000000,wall_seconds=180,rss_mib=768,
        watch_pc=[0,0x11800000,0x10000000,0x11e03608],key=[])
    proposed=plan(args,segment)
    # A future runner must first materialize and verify this new independent
    # inode. This is an expected pin, not a claim that the path exists now.
    proposed['input_roles']['nand']=dict(pair['NAND'],path=str(child))
    proposed['environment']['PN_AUDIT_SNAPSHOT_FLASH']=str(child)
    proposed['input_copy_not_materialized']=True
    (out/'SEGMENT-PLAN.json').write_text(json.dumps(proposed,indent=2)+'\n')
    doc=dict(schema='si34-descriptor-whole-model-plan-only/1',original_CPU_case_provenance=pin(a.cpu_case),
        original_boundary=pair,source_record=transition,roles=roles,action='whole-model',trigger='step',trigger_value=0,
        paused_resumed_boundary=True,next_original_Save_instruction_before_reset=0,
        fresh_independent_model_process_required=True,independent_input_copy_required=dict(source=pair['NAND'],
            expected=proposed['input_roles']['nand'],must_have_different_inode=True,read_only_during_execution=True),
        proposed_segment=pin(out/'SEGMENT-PLAN.json'),executed=False,model_started=False,new_full_media_created=False,
        awaiting_space_window=True,resource_gate_free_bytes=2200*1024*1024,
        unchanged_observer_expected_phases=['initial','before-event','whole-model-reset-entry','whole-model-reset-return','final'],
        transient_new_full_media_copies=6,transient_new_raw_bytes=6*138412032,
        additional_snapshots_and_delta_space_must_be_reserved=True,
        expected_checks_requiring_fresh_actual_observation=[
            'Original registers, controller, complete32MiBRAM and active Save context restored before the action.',
            'Real before-event pending record equals descriptor4416, before any new guest instruction or NAND command.',
            'Existing EVENT_RESET is handled by the unchanged machine reset path, with entry and return captured.',
            'CPU reset fields observed; whole-machine and scheduler counters each increment exactly once.',
            'All32MiBSDRAM zero at reset return; no CPU-only RAM-preservation assumption.',
            'Committed NAND remains byte-identical at the boundary.',
            'CM NAND controller is inspected and compared; no undocumented controller reset is invented.',
            'Keypad/controller reset state and pending IRQ are read from the new actual snapshot.',
            'Original Boot1/Boot2/3.1 code and actual UI frame observed; clean stop alone does not qualify Home.',
            'Only if stock UI is ready, normal browse/select/launch and actual strict reopen are observed.',
            'Separate complete native outer-file inventory and full container hash compare; no component proof substitutes for UI recovery.'],
        source_action='Existing cpu_events |= EVENT_RESET, not a CPU-only action or a fresh cold process',
        failed_CPU_case_retained=True,prior_idle_success_does_not_qualify_this_case=True,
        model_semantics_modification_allowed=False,PC_override_allowed=False,MMIO_success_fabrication_allowed=False,
        only_identical_raw_captures_reclaimable_before_unique_state_checkpoint=True,
        all_unique_snapshots_and_final_media_must_be_checkpointed=True,
        physical_hardware=False,physical_RESET_or_power_loss_equivalence=False,whole_system_acceptance=False,
        planner=pin(__file__))
    (out/'REQUEST.json').write_text(json.dumps(doc,indent=2)+'\n')
    print(json.dumps(dict(request=pin(out/'REQUEST.json'),guest_executed=False,new_full_media_created=False)))


if __name__=='__main__':main()
