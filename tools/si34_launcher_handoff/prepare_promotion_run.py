#!/usr/bin/env python3
"""Prepare a separate ordinary promoter upload or keypad run. Does not execute."""
import argparse,json,os,shutil,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from si34_launcher_manifest import check,read_json,pinned,file_pin
from ordinary_promotion import PHASES,READBACK,prepare,command,validate_plan
from execute_live_run import ordinary_argv_only

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    for name in ('parent','build','output','nand-child'):ap.add_argument('--'+name,type=Path,required=True)
    ap.add_argument('--phase',choices=PHASES,required=True);ap.add_argument('--ui',type=Path)
    ap.add_argument('--recovery-anchor',type=Path,help='Explicit verified forensic storage and fresh Boot1 recovery anchor')
    a=ap.parse_args();parent=read_json(a.parent)
    previous=read_json(pinned(parent['invocation'],1024*1024))['inputs']
    inputs={k:previous[k]for k in ('model','boot1','fixed_time')}
    inputs['snapshot']=parent['paired_state']['snapshot']
    for spec in inputs.values():pinned(spec,32*1024*1024)
    ui=read_json(a.ui)if a.ui else dict(seconds=90 if a.phase=='promotion-ui' else 15,events=[])
    record=prepare(a.phase,a.build,a.parent,inputs,ui,a.recovery_anchor)
    out=a.output.resolve();child=a.nand_child.absolute()
    check(child.name=='media.child.raw' and out.parent==child.parent and
          not child.exists() and not child.is_symlink() and not out.exists(),'new owned child/run pair required')
    original=pinned(parent['paired_state']['NAND'],138412032);source=file_pin(original)
    check(shutil.disk_usage(original.parent).free>1400*1024*1024,'copy resource window')
    argv=command(inputs,out,ui,a.phase,record);ordinary_argv_only(argv)
    child.parent.mkdir(parents=True,exist_ok=True)
    with original.open('rb')as src,child.open('xb')as dst:
        shutil.copyfileobj(src,dst,65536);dst.flush();os.fsync(dst.fileno())
    target=file_pin(child)
    check(all(source[k]==target[k]for k in ('bytes','sha256'))and file_pin(original)==source and
          (original.stat().st_dev,original.stat().st_ino)!=(child.stat().st_dev,child.stat().st_ino),
          'paired source changed or child aliases it')
    child.chmod(0o444);out.mkdir(exist_ok=False)
    relocation=dict(source=source,target=target,snapshot_unchanged=inputs['snapshot'],
        source_unchanged=True,independent_inode=True,host_copy_only=True,guest_state_or_flags_changed=False)
    environment=dict(PN_HISTORY_SPARSE_FLAGS='1',PN_NAND_READONLY='1',PN_AUDIT_SNAPSHOT_FLASH=str(child),
        PN_AUDIT_SNAPSHOT_BOOT1=inputs['boot1']['path'],PN_NAND_AUDIT=str(out/'nand.jsonl'),
        PN_NAND_AUDIT_MAX_SITES='65536',PN_NAND_DELTA=str(out/'media.delta'),LD_PRELOAD=inputs['fixed_time']['path'])
    plan=dict(schema='si34-ordinary-container-promotion-plan/1',phase=a.phase,guest_executed=False,
        physical_execution_allowed=False,source_result=file_pin(a.parent),build=file_pin(a.build),
        inputs=inputs,expected_task_child=target,NAND_relocation=relocation,run_directory=str(out),
        argv=argv,environment=environment,UI=ui,readbacks={'promoter':READBACK}if a.phase=='promotion-upload'else{},
        expected_USB_actions=2 if a.phase=='promotion-upload'else 0,document_exports=[],
        paired_payload_uploaded=False,model_transition=None,failed_readonly_GET_parent=None,
        experimental_live_transition_possible=False,ordinary_promotion=record,
        planner=file_pin(Path(__file__)),ordinary_input_validator=file_pin(Path(__file__).with_name('execute_live_run.py')),
        acceptance='Clean model/media pairing only. Actual promotion needs dialog plus independent exact native file inventory; no automatic promotion acceptance.')
    if 'recovery_anchor'in record:plan['schema']='si34-ordinary-container-promotion-recovery-plan/1'
    validate_plan(plan)
    with(out/'PLAN.json').open('x')as f:json.dump(plan,f,indent=2);f.write('\n')
    print(json.dumps(dict(plan=file_pin(out/'PLAN.json'),guest_executed=False,launcher_dispatched=False)))
if __name__=='__main__':main()
