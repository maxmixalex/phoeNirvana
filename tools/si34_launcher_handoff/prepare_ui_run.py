#!/usr/bin/env python3
"""Prepare ordinary timed keys from an accepted paired stock endpoint."""
import argparse
import json
import os
from pathlib import Path
import shutil
import sys

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from si34_launcher_manifest import check,read_json,pinned,file_pin
from run_si2_ui_step import compile_plan


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--parent',type=Path,required=True)
    p.add_argument('--ui',type=Path,required=True)
    p.add_argument('--output',type=Path,required=True)
    p.add_argument('--nand-child',type=Path,
        help='exclusively copy this exact accepted media to a new owned native path')
    a=p.parse_args();parent=read_json(a.parent)
    check(parent['schema']=='si34-ordinary-stock-model-result/1' and
        (parent.get('upload_and_GET_accepted') or parent.get('model_segment_accepted')) and
        parent['source_inputs_unchanged'],'requires an accepted paired ordinary stock endpoint')
    invocation=read_json(pinned(parent['invocation'],1024*1024));roles=invocation['inputs']
    inputs={name:roles[name] for name in ('model','boot1','fixed_time','candidate','payload')}
    inputs['snapshot']=parent['paired_state']['snapshot']
    for spec in inputs.values():pinned(spec,32*1024*1024)
    original=pinned(parent['paired_state']['NAND'],138412032)
    child=original;relocation=None
    out=a.output.resolve()
    if a.nand_child:
        child=a.nand_child.absolute()
        check(child.name=='media.child.raw' and out.parent==child.parent,
            'relocated child and phase must share the new owned directory')
        check(not child.exists() and not child.is_symlink(),'new child path must not exist')
        child.parent.mkdir(parents=True,exist_ok=True)
        check(shutil.disk_usage(child.parent).free>1400*1024*1024,'relocation resource window')
        source_before=file_pin(original)
        with original.open('rb')as src,child.open('xb')as dst:
            shutil.copyfileobj(src,dst,65536);dst.flush();os.fsync(dst.fileno())
        target=file_pin(child)
        check(all(target[k]==source_before[k]for k in ('bytes','sha256')) and
              file_pin(original)==source_before,'relocation bytes/source differ')
        check((child.stat().st_dev,child.stat().st_ino)!=(original.stat().st_dev,original.stat().st_ino),
              'relocation is not an independent inode')
        child.chmod(0o444)
        relocation=dict(source=source_before,target=target,source_unchanged=True,
            independent_inode=True,snapshot_unchanged=inputs['snapshot'],host_copy_only=True,
            guest_state_or_flags_changed=False)
    check(out.parent==child.parent,'UI phase must reuse this one owned child')
    out.mkdir(exist_ok=False)
    ui=read_json(a.ui);events=compile_plan(ui)
    check(1<=ui['seconds']<=60,'UI duration bound')
    argv=[inputs['model']['path'],'--model','cm-cas','--cm-identity-profile','observed-cm-cas-20261205',
        '--snapshot-in',inputs['snapshot']['path'],'--max-guest-us',str(ui['seconds']*1000000),
        '--max-instructions','8000000000','--max-wall-seconds','210','--no-instruction-tail',
        '--stop-on-bad','--stop-on-fault','--trace-limit','0','--io-trace-limit','0',
        '--summary',str(out/'summary.json'),'--trace',str(out/'trace.jsonl'),
        '--frame',str(out/'final.ppm'),'--frame-dir',str(out),'--snapshot-out',str(out/'final.snp')]
    for event in events:argv+=['--key-at-us',*map(str,event)]
    for seconds in ui.get('frames',[]):
        check(0<seconds<=ui['seconds'],'frame time bound')
        argv+=['--frame-at-us',str(round(seconds*1000000))]
    for event in ui.get('touch',[]):
        check(len(event)==5 and 0<=event[0]<ui['seconds'],'touch event shape/time')
        argv+=['--touch-at-us',*map(str,[round(event[0]*1000000),*event[1:]])]
    watches=ui.get('watch_pc',[])
    check(len(watches)<=16 and all(type(x)is int and 0x10000000<=x<0x10b00000 and x%4==0 for x in watches),
        'bounded original ARM observation addresses')
    if watches:
        limit=ui.get('watch_pc_limit',16)
        check(type(limit)is int and 1<=limit<=64,'PC observation record bound')
        argv+=['--watch-pc-limit',str(limit)]
        for address in watches:argv+=['--watch-pc',hex(address)]
    readbacks={}
    if ui.get('get_candidate'):
        argv+=['--usb-after-us',str(round(ui.get('usb_after',1)*1000000)),
               '--get-file','/si34-preflight.tns',str(out/'readback-preflight.tns')]
        readbacks['candidate']='readback-preflight.tns'
    env=dict(PN_HISTORY_SPARSE_FLAGS='1',PN_NAND_READONLY='1',PN_AUDIT_SNAPSHOT_FLASH=str(child),
        PN_AUDIT_SNAPSHOT_BOOT1=inputs['boot1']['path'],PN_NAND_AUDIT=str(out/'nand.jsonl'),
        PN_NAND_AUDIT_MAX_SITES='65536',PN_NAND_DELTA=str(out/'media.delta'),LD_PRELOAD=inputs['fixed_time']['path'])
    plan=dict(schema='si34-ordinary-stock-UI-plan/1',guest_executed=False,physical_execution_allowed=False,
        source_result=file_pin(a.parent),source_plan=file_pin(a.ui),inputs=inputs,
        expected_task_child=file_pin(child),NAND_relocation=relocation,
        run_directory=str(out),argv=argv,environment=env,
        UI=ui,expanded_keys=events,readbacks=readbacks,installer_or_guest_state_injection=False,
        visual_result_not_inferred=True,planner=file_pin(Path(__file__)))
    (out/'PLAN.json').write_text(json.dumps(plan,indent=2)+'\n')
    print(json.dumps(dict(plan=file_pin(out/'PLAN.json'),guest_executed=False)))


if __name__=='__main__':main()
