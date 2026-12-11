#!/usr/bin/env python3
"""Prepare exact ordinary stock upload/GET inputs; never execute the model.

The output binds the preserved stock snapshot to its recorded effective NAND,
the actual blocked PRG, and its complete paired PNCZ. No installer is involved.
"""
import argparse
import json
from pathlib import Path
import sys

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from si34_launcher_manifest import check,read_json,pinned,file_pin


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--stock-result',type=Path,required=True)
    parser.add_argument('--build',type=Path,required=True)
    parser.add_argument('--payload-receipt',type=Path,required=True)
    parser.add_argument('--run-directory',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args();parent=read_json(args.stock_result)
    check(parent['schema']=='si34-stock-lifecycle-result/1' and parent['clean_model_segment'] and
          parent['source_inputs_unchanged'],'requires the real cold stock parent')
    state=parent['paired_state'];pinned(state['snapshot'],32*1024*1024)
    check(state['snapshot']['sha256']=='66302331845628305e83d3307e3631f82e44f2a3750e150645f521d4688e1a78' and
          state['NAND']['sha256']=='60a2caee8bf7f3575dfbe46930abc81f1015705f82f535c63b7f55db01a1c67e',
          'unreviewed original stock parent')
    old_plan=read_json(pinned(parent['plan'],1024*1024));roles=old_plan['input_roles']
    for name in ('model','boot1','fixed_time'):pinned(roles[name],8*1024*1024)
    build=read_json(args.build);check(build['schema']=='si34-ordinary-launcher-preflight-build/1' and
        build['successful_transition_possible'] is False and build['stock_handoff_qualified'] is False,
        'candidate must retain unconditional handoff refusal')
    tns=next(x for x in build['artifacts'] if x['path'].endswith('/launcher-preflight-blocked.tns'))
    pinned(tns,128*1024);payload=read_json(args.payload_receipt)
    check(payload['schema']=='si34-blocked-ordinary-PRG-paired-PNCZ/1' and payload['build']==file_pin(args.build) and
          payload['successful_transition_possible'] is False,'payload is not paired to this exact candidate')
    pncz=payload['payload'];pinned(pncz,0x700000-1)
    run=args.run_directory.resolve();child=run/'media.child.raw'
    expected_child=dict(state['NAND'],path=str(child))
    available=child.exists()
    if available:check(file_pin(child)==expected_child,'task child preimage differs')
    argv=[roles['model']['path'],'--model','cm-cas','--cm-identity-profile','observed-cm-cas-20261205',
        '--snapshot-in',state['snapshot']['path'],'--max-guest-us','60000000',
        '--max-instructions','4000000000','--max-wall-seconds','180','--no-instruction-tail',
        '--stop-on-bad','--stop-on-fault','--trace-limit','0','--io-trace-limit','0',
        '--usb-after-us','500000','--send-file',tns['path'],'/si34-preflight.tns',
        '--send-file',pncz['path'],'/payload.pncz.tns',
        '--get-file','/si34-preflight.tns',str(run/'readback-preflight.tns'),
        '--get-file','/payload.pncz.tns',str(run/'readback-payload.pncz.tns'),
        '--usb-list','/','--stop-after-usb',
        '--summary',str(run/'summary.json'),'--trace',str(run/'trace.jsonl'),
        '--frame',str(run/'after-upload.ppm'),'--snapshot-out',str(run/'after-upload.snp')]
    environment=dict(PN_HISTORY_SPARSE_FLAGS='1',PN_NAND_READONLY='1',PN_AUDIT_SNAPSHOT_FLASH=str(child),
        PN_AUDIT_SNAPSHOT_BOOT1=roles['boot1']['path'],PN_NAND_AUDIT=str(run/'nand.jsonl'),
        PN_NAND_AUDIT_MAX_SITES='65536',PN_NAND_DELTA=str(run/'media.delta'),LD_PRELOAD=roles['fixed_time']['path'])
    report=dict(schema='si34-ordinary-preflight-execution-plan/1',status='prepared-not-run',
        source_result=file_pin(args.stock_result),source_plan=parent['plan'],
        build=file_pin(args.build),payload_receipt=file_pin(args.payload_receipt),
        inputs=dict(snapshot=state['snapshot'],model=roles['model'],boot1=roles['boot1'],
            fixed_time=roles['fixed_time'],candidate=tns,payload=pncz),
        expected_task_child=expected_child,task_child_available_and_verified=available,
        restore_requirement='Materialize this exact60a2 graph endpoint once into the new task-owned path; keep recovery graph/source pins. Do not substitute historical107 or change boot/scheduler flags.',
        run_directory=str(run),argv=argv,environment=environment,
        resource_window_required=True,guest_executed=False,
        upload_acceptance=['unchanged source inputs and task child while guest runs',
            'both sends and both GETs complete; downloaded bytes+SHA equal the exact uploaded files',
            'model exits without bad/fault/unsupported access; complete NAND audit and intent==commit',
            'apply completed exported delta only after process stops; pair that output NAND with after-upload.snp'],
        next_UI_segment=dict(status='requires observed post-upload Documents frame',
            input='the upload output snapshot plus its own NAND',
            action='Use normal stock Documents UI to select si34-preflight.tns and pressEnter; no native function/PC injection',
            bounds=dict(max_guest_seconds=60,max_instructions=4000000000,max_wall_seconds=180),
            positive_preflight_evidence='Actual candidate dialog: Container checked. Original OS filesystem handoff is not qualified. Original OS preserved.',
            distinguish_failures=['unsupported ordinary PRG format','hardware/boot-context rejection','payload memory/read/hash rejection',
                                  'PNSC missing/header/UUID/length/read/close failure'],
            after_return='Dismiss normally, check live stock frame and VFS/REL handles, perform ordinary USB GET; do not call resident or unmount'),
        proposed_later_handoff=dict(enabled=False,
            insertion='After every memory/display/ADC guard, immediately before the assembly transition',
            requirements=['actual ordinary task/SVC context, original stack and source function identities',
                'original preemption8 with exact old8/10 restoration on refusal',
                'A mount_refs1 and corresponding REL drive refs1, valid empty VFS/REL file tables, validated uncontended native locks',
                'use original VFS unmountA; inspect actual detached state and completed original full-volume commit',
                'no further ordinary file calls on successful path; stage diagnostic MMIO is separate',
                'if device quiesce returns early, native VFS remountREL/A/fx000 and validate restoration before original UI return',
                'whole-model instruction/lock/controller trace must establish exclusion; no private-instance lease substitution']),
        physical_execution_allowed=False,tool=file_pin(Path(__file__)))
    args.output.parent.mkdir(parents=True,exist_ok=True)
    with args.output.open('x')as stream:stream.write(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(plan=file_pin(args.output),task_child_available=available,guest_executed=False)))


if __name__=='__main__':main()
