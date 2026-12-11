#!/usr/bin/env python3
"""Prepare an ordinary USB/UI run of the separate v2 experimental PRG.

Only accepted paired snapshots, exact owned NAND copies and ordinary input
events are allowed. Platform metadata grants no physical-release permission.
"""
import argparse
import json
import os
from pathlib import Path
import shutil
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from si34_launcher_manifest import check,read_json,pinned,file_pin
from run_si2_ui_step import compile_plan
from execute_live_run import ordinary_argv_only
from live_model_profile import model_profile,STOCK_MODEL_SHA
from ordinary_documents import prepare_exports
from readonly_get_resume import admit as admit_readonly_get_resume
from ordinary_container import prepare as prepare_container, transfer_argv, PHASES as CONTAINER_PHASES, is_put, readback
from installed_launcher import prepare as prepare_installed, validate_plan as validate_installed_plan


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('parent','build','output'):p.add_argument('--'+name,type=Path,required=True)
    p.add_argument('--phase',choices=('upload','ui',*CONTAINER_PHASES),required=True)
    p.add_argument('--upload-payload',action='store_true',
        help='ordinary USB upload and exact GET of the build-pinned paired PNCZ, then the candidate')
    p.add_argument('--storage-binding',type=Path,help='exact Standard8192 binding for a separate stock USB container phase')
    p.add_argument('--ui',type=Path)
    p.add_argument('--nand-child',type=Path)
    p.add_argument('--audit-model-build',type=Path)
    p.add_argument('--audit-model-tests',type=Path)
    p.add_argument('--audit-model-comparison',type=Path)
    p.add_argument('--resume-unfinished-readonly-get',action='store_true')
    p.add_argument('--installation-completion',type=Path,
        help='Exact independently verified promoter completion, for a separate installed Launcher upload')
    p.add_argument('--installation-revision',type=Path,
        help='Explicit same-container runtime revision; requires new exact payload/Launcher PUT and GET')
    a=p.parse_args();parent=read_json(a.parent);build=read_json(a.build)
    check(not a.upload_payload or a.phase=='upload','payload upload requires the upload phase')
    is_container=a.phase in CONTAINER_PHASES
    check(bool(a.storage_binding)==is_container,'storage binding is required only for container phases')
    check(not is_container or (a.nand_child and not a.resume_unfinished_readonly_get and
        not any((a.audit_model_build,a.audit_model_tests,a.audit_model_comparison))),
        'container phase requires a new owned NAND copy and the original stock model')
    recovery=admit_readonly_get_resume(a.parent)if a.resume_unfinished_readonly_get else None
    is_installed=bool(a.installation_completion or a.installation_revision or parent.get('installed_launcher'))
    check(not is_installed or (not is_container and not a.resume_unfinished_readonly_get and a.nand_child),
        'installed Launcher needs a new owned child and its own explicit ancestry')
    check(is_installed or recovery is not None or (parent['schema'] in
        ('si34-ordinary-stock-model-result/1','si34-live-launcher-model-result/2') and
        parent['model_segment_accepted'] and parent['source_inputs_unchanged']),'accepted real parent required')
    check(build['schema']=='si34-ordinary-launcher-live-VFS-build/2' and
        build['physical_launch_allowed'] is False and build['installer_created'] is False and
        build['stock_handoff_qualified'] is False,'only the explicit experimental candidate')
    tns=next(x for x in build['artifacts']if x['path'].endswith('/launcher-live-vfs-experimental.tns'))
    pinned(tns,128*1024);pinned(build['paired_payload'],0x700000-1)
    previous=read_json(pinned(parent['invocation'],1024*1024))['inputs']
    inputs={name:previous[name]for name in ('model','boot1','fixed_time')}
    inputs.update(snapshot=parent['paired_state']['snapshot'],candidate=tns,payload=build['paired_payload'])
    for spec in inputs.values():pinned(spec,32*1024*1024)
    profile=None;model_args=(a.audit_model_build,a.audit_model_tests,a.audit_model_comparison)
    if any(model_args):
        check(all(model_args),'all three exact model identity/comparison/test records are required')
        profile=model_profile(*(file_pin(x)for x in model_args),inputs['model'])
        inputs.update(model=profile['to_model'],prior_model=profile['from_model'],
            model_build=profile['model_build'],encoding_tests=profile['encoding_tests'],
            model_source_comparison=profile['source_comparison'],model_profile_validator=profile['validator'])
    else:
        check(inputs['model']['sha256']==STOCK_MODEL_SHA,
            'new executable requires explicit model-profile transition records')
    ui=read_json(a.ui)if a.ui else dict(seconds=90 if is_container else 10,events=[])
    check(type(ui['seconds'])is int and 1<=ui['seconds']<=90,'bounded UI duration')
    events=compile_plan(ui);readbacks={};actions=0;document_exports=[]
    installed=prepare_installed(a.phase,a.installation_completion,a.build,a.parent,inputs,profile,ui,
        a.upload_payload,bool(a.nand_child),a.installation_revision)if is_installed else None
    container=prepare_container(a.phase,a.storage_binding,a.build,a.parent,inputs,ui)if is_container else None
    original=pinned(parent['paired_state']['NAND'],138412032);child=original;relocation=None
    out=a.output.resolve()
    if a.nand_child:
        child=a.nand_child.absolute()
        check(child.name=='media.child.raw' and out.parent==child.parent,'owned child/run relationship')
        check(not child.exists() and not child.is_symlink(),'child must be new')
        child.parent.mkdir(parents=True,exist_ok=True)
        check(shutil.disk_usage(child.parent).free>1400*1024*1024,'copy resource window')
        source=file_pin(original)
        with original.open('rb')as src,child.open('xb')as dst:
            shutil.copyfileobj(src,dst,65536);dst.flush();os.fsync(dst.fileno())
        target=file_pin(child)
        check(all(source[k]==target[k]for k in ('bytes','sha256')) and file_pin(original)==source,
            'paired source or copy changed')
        check((original.stat().st_dev,original.stat().st_ino)!=(child.stat().st_dev,child.stat().st_ino),
            'task child must have an independent inode')
        child.chmod(0o444)
        relocation=dict(source=source,target=target,snapshot_unchanged=inputs['snapshot'],
            source_unchanged=True,independent_inode=True,host_copy_only=True,guest_state_or_flags_changed=False)
    check(out.parent==child.parent,'exact one task-owned child')
    out.mkdir(exist_ok=False)
    argv=[inputs['model']['path'],'--model','cm-cas','--cm-identity-profile','observed-cm-cas-20261205',
        '--snapshot-in',inputs['snapshot']['path'],'--max-guest-us',str(ui['seconds']*1000000),
        '--max-instructions','12000000000','--max-wall-seconds','330','--no-instruction-tail',
        '--stop-on-bad','--stop-on-fault','--trace-limit','0','--io-trace-limit','0',
        '--summary',str(out/'summary.json'),'--trace',str(out/'trace.jsonl'),
        '--frame',str(out/'final.ppm'),'--frame-dir',str(out),'--snapshot-out',str(out/'final.snp')]
    if is_container:
        argv+=transfer_argv(a.phase,inputs['container'],out)
        readbacks={'container':readback(a.phase)}if not is_put(a.phase)else{}
        actions=1
    elif a.phase=='upload':
        check(not events and not ui.get('touch') and not ui.get('document_exports'),
            'candidate upload cannot also open or export native documents')
        argv+=['--usb-after-us','500000']
        if a.upload_payload:
            argv+=['--send-file',inputs['payload']['path'],'/payload.pncz.tns',
                '--get-file','/payload.pncz.tns',str(out/'readback-payload.pncz.tns')]
            readbacks['payload']='readback-payload.pncz.tns';actions+=2
        argv+=['--send-file',tns['path'],'/si34-live-v2.tns',
            '--get-file','/si34-live-v2.tns',str(out/'readback-v2.tns'),'--stop-after-usb']
        readbacks['candidate']='readback-v2.tns';actions+=2
    else:
        for event in events:argv+=['--key-at-us',*map(str,event)]
        for event in ui.get('touch',[]):
            check(len(event)==5 and 0<=event[0]<ui['seconds'],'bounded touch event')
            argv+=['--touch-at-us',*map(str,[round(event[0]*1000000),*event[1:]])]
        for seconds in ui.get('frames',[]):
            check(0<seconds<=ui['seconds'],'frame time bounds')
            argv+=['--frame-at-us',str(round(seconds*1000000))]
        watches=ui.get('watch_pc',[])
        check(len(watches)<=16 and all(type(x)is int and 0x10000000<=x<0x12000000 and x%4==0 for x in watches),
            'bounded native ARM observations only')
        if watches:
            argv+=['--watch-pc-limit','64']
            for address in watches:argv+=['--watch-pc',hex(address)]
        if 'stop_before_pc' in ui:
            address=ui['stop_before_pc']
            check(type(address)is int and 0x10000000<=address<0x12000000 and address%4==0,
                'bounded native ARM observation stop only')
            check(not ui.get('get_candidate') and not ui.get('document_exports'),
                'observation stop cannot interrupt a requested USB transfer')
            argv+=['--stop-pc',hex(address)]
        if ui.get('get_candidate'):
            check(not ui.get('document_exports'),'candidate and native documents have different path contexts')
            argv+=['--usb-after-us',str(round(ui.get('usb_after',1)*1000000)),
                '--get-file','/si34-live-v2.tns',str(out/'readback-v2.tns')]
            readbacks={'candidate':'readback-v2.tns'};actions=1
        if ui.get('document_exports'):
            check(profile is not None,'native document exports require explicit new model binding')
            after=ui.get('usb_after',1)
            check(type(after)in (int,float) and 0<=after<ui['seconds'],'bounded native USB time')
            document_exports=prepare_exports(ui['document_exports'],out,inputs)
            argv+=['--usb-after-us',str(round(after*1000000)),'--usb-protocol','nnse']
            for export in document_exports:
                argv+=['--get-file',export['remote'],str(out/export['file'])]
            actions=len(document_exports)
    if recovery:
        check(a.phase=='ui' and not events and not ui.get('touch') and len(document_exports)==1 and
            document_exports[0]['remote']==recovery['unfinished_remote'],
            'explicit unfinished-GET recovery allows only the same read-only request')
    ordinary_argv_only(argv)
    environment=dict(PN_HISTORY_SPARSE_FLAGS='1',PN_NAND_READONLY='1',PN_AUDIT_SNAPSHOT_FLASH=str(child),
        PN_AUDIT_SNAPSHOT_BOOT1=inputs['boot1']['path'],PN_NAND_AUDIT=str(out/'nand.jsonl'),
        PN_NAND_AUDIT_MAX_SITES='65536',PN_NAND_DELTA=str(out/'media.delta'),LD_PRELOAD=inputs['fixed_time']['path'])
    plan=dict(schema='si34-live-launcher-execution-plan/2',phase=a.phase,guest_executed=False,
        physical_execution_allowed=False,source_result=file_pin(a.parent),build=file_pin(a.build),
        inputs=inputs,expected_task_child=file_pin(child),NAND_relocation=relocation,
        run_directory=str(out),argv=argv,environment=environment,UI=ui,expanded_keys=events,
        readbacks=readbacks,document_exports=document_exports,expected_USB_actions=actions,
        paired_payload_uploaded=a.upload_payload,
        document_export_helper=file_pin(Path(__file__).with_name('ordinary_documents.py')),
        planner=file_pin(Path(__file__)),
        model_transition=profile,
        failed_readonly_GET_parent=recovery,
        ordinary_input_validator=file_pin(Path(__file__).with_name('execute_live_run.py')),
        no_installer_no_PC_no_flags_injection=True,experimental_live_transition_possible=not is_container,
        acceptance='Only clean completed model+media pairing; stock handoff/SRAM/resident/application outcomes require independent observations')
    if container:plan['container_staging']=container
    if installed:
        plan['installed_launcher']=installed
        validate_installed_plan(plan)
    if a.ui:plan['source_plan']=file_pin(a.ui)
    with (out/'PLAN.json').open('x')as f:f.write(json.dumps(plan,indent=2)+'\n')
    print(json.dumps(dict(plan=file_pin(out/'PLAN.json'),guest_executed=False)))


if __name__=='__main__':main()
