#!/usr/bin/env python3
"""Prepare ordinary stock-OS upload/readback steps; never run a guest.

An absent, archived NAND is reported as a prerequisite. A snapshot may only be
resumed with its recorded NAND/Boot1. No installer or replacement state is used.
"""
import argparse
import json
from pathlib import Path

from si34_launcher_manifest import check, read_json, pinned, file_pin


def availability(spec):
    path=Path(spec['path'])
    if not path.exists():
        return dict(pin=spec,available=False,verified=False)
    check(file_pin(path)==spec,'present parent artifact differs: '+str(path))
    return dict(pin=spec,available=True,verified=True)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--stock-result',type=Path,required=True)
    parser.add_argument('--build',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    parent=read_json(args.stock_result)
    check(parent['schema']=='si34-stock-lifecycle-result/1' and
          parent['clean_model_segment'] and parent['source_inputs_unchanged'] and
          parent['paired_state'] and not parent['ordinary_OS64_exit'],
          'requires an actual independently cold-booted stock result')
    plan=read_json(pinned(parent['plan'],1024*1024))
    roles=plan['input_roles']
    for name in ('model','boot1','fixed_time'):
        check(file_pin(roles[name]['path'])==roles[name],name+' input differs')
    summary=parent['summary']
    check(summary['model']=='cm-cas' and summary['ram_mib']==32 and
          summary['scheduler_phase']['known'] and not summary['unsupported_accesses'],
          'parent is not an observed CM32 stock endpoint')
    build=read_json(args.build)
    check(build['schema']=='si34-ordinary-launcher-preflight-build/1' and
          build['stock_handoff_qualified'] is False and
          build['successful_transition_possible'] is False and
          build['normal_PRG_execution_tested'] is False and
          build['physical_launch_allowed'] is False and build['installer_created'] is False,
          'requires the deliberately refusing ordinary PRG candidate')
    tns=next(x for x in build['artifacts'] if x['path'].endswith('/launcher-preflight-blocked.tns'))
    path=pinned(tns,128*1024)
    check(path.read_bytes()[:4]==b'PRG\0','ordinary PRG prefix missing')
    state={name:availability(spec) for name,spec in parent['paired_state'].items()}
    target='/si34-preflight.tns'
    output_directory=str(args.output.resolve().parent/'ordinary-upload-run')
    # This is a command template, not executable authorization or a runner.
    # CHILD_NAND must be a newly materialized copy of the exact pinned parent.
    argv=[roles['model']['path'],'--model','cm-cas','--cm-identity-profile','observed-cm-cas-20261205',
          '--snapshot-in',parent['paired_state']['snapshot']['path'],
          '--max-guest-us','10000000','--max-instructions','800000000','--max-wall-seconds','60',
          '--no-instruction-tail','--stop-on-bad','--stop-on-fault','--trace-limit','0','--io-trace-limit','0',
          '--usb-after-us','500000','--send-file',str(path),target,
          '--get-file',target,output_directory+'/readback.tns','--stop-after-usb',
          '--summary',output_directory+'/summary.json','--trace',output_directory+'/trace.jsonl',
          '--frame',output_directory+'/after-upload.ppm','--snapshot-out',output_directory+'/after-upload.snp']
    result=dict(schema='si34-ordinary-launcher-stock-plan/1',status='prepared-not-executed',
        stock_result=file_pin(args.stock_result),parent_plan=parent['plan'],
        candidate_build=file_pin(args.build),candidate=tns,parent_state=state,
        parent_model_inputs={k:roles[k] for k in ('model','boot1','fixed_time')},
        exact_parent_available=all(v['available'] for v in state.values()),
        upload_and_GET=dict(argv_template=argv,remote=target,
            environment_template=dict(PN_HISTORY_SPARSE_FLAGS='1',PN_NAND_READONLY='1',
                PN_AUDIT_SNAPSHOT_FLASH='CHILD_NAND',PN_AUDIT_SNAPSHOT_BOOT1=roles['boot1']['path'],
                PN_NAND_AUDIT=output_directory+'/nand.jsonl',PN_NAND_AUDIT_MAX_SITES='65536',
                PN_NAND_DELTA=output_directory+'/media.delta',LD_PRELOAD=roles['fixed_time']['path']),
            required_result='USB send and GET both finish, GET bytes+SHA equal the exact candidate, parent pins unchanged, completed COW delta paired with new snapshot'),
        open_via_document_UI=dict(precondition='Use the new upload snapshot with its own completed NAND delta, after viewing the actual stock Documents list',
            operation='Navigate to si34-preflight.tns through ordinary stock Documents UI and press Enter. Derive keys from the observed list; do not call a guest function directly.',
            stop_bound='one bounded 10-second segment after selection; capture before/after frames and ordinary error response',
            format_rejection='Record PRG dispatch false if stock treats it as an unsupported/corrupt ordinary document; do not install anything',
            expected_candidate_response='Candidate-specific model/boot-context/memory/payload error is possible. With no paired PNCZ, PNSC preflight completion is not expected.',
            independent_results=['ordinary_PRG_dispatch_observed','PNSC_preflight_completed','stock_handoff_qualified'],
            execution_control='No PC/register injection, no install, no permission/status flag override, no private REL unmount'),
        mismatch_rule='Never combine historical107 snapshot with current saved-document media. If the exact parent is unavailable, reconstruct its exact media graph or perform a new cold Boot1 from one current pinned graph endpoint.',
        resources='No snapshot/NAND/image copied by this tool. One task-owned child is required only when the model run is scheduled.',
        guest_execution=False,ordinary_PRG_dispatch_observed=False,PNSC_preflight_completed=False,
        stock_handoff_qualified=False,physical_launch_allowed=False,tool=file_pin(Path(__file__)))
    args.output.parent.mkdir(parents=True,exist_ok=True)
    with args.output.open('x') as stream:stream.write(json.dumps(result,indent=2)+'\n')
    print(json.dumps(dict(plan=file_pin(args.output),exact_parent_available=result['exact_parent_available'],
                         guest_execution=False)))


if __name__=='__main__':
    main()
