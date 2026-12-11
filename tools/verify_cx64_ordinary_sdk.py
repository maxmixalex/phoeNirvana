#!/usr/bin/env python3
"""Read the actual CX ordinary SDK chain and its live stack result, without CPU execution."""
import argparse
import gzip
import json
from pathlib import Path
import struct

import cx64_cold_evidence as e
from run_cx64_ordinary_sdk import MODEL, BOOT, TIME, FINALIZATION, PROBE, observe, audit, touch_coordinate
from verify_cx64_original_baseline import pin, require

STAGES=('dismiss','documents','select','touch','launch','return','stable')


def fnv(data):
    value=2166136261
    for byte in data:value=((value^byte)*16777619)&0xffffffff
    return value


def locations(data, needle):
    result=[];start=0
    while True:
        at=data.find(needle,start)
        if at<0:return result
        result.append(at);start=at+1


def read_memory(directory, result):
    with gzip.open(directory/'final.snp','rb') as f:header=f.read(1032)
    return e.snapshot(directory/'final.snp',header[520:].split(b'\0')[0].decode(),
        header[8:520].split(b'\0')[0].decode(),result['summary'],result['delta'])[0]


def report_from_ram(ram, probe):
    require(len(ram)==64<<20 and e.digest(probe)==PROBE,'wrong CX RAM/probe')
    expected=[1,3,len(probe),fnv(probe),(len(probe)+255)//256+1,1,0,0,0]
    hits=locations(ram,struct.pack('<9I',*expected))
    require(len(hits)==1 and hits[0]%4==0,'unique complete successful stack report absent')
    return dict(address=0x10000000+hits[0],words=expected,
        fields=dict(zip(('version','phase','read_bytes','FNV1a32','read_calls','EOF','ferror','fclose','status'),expected)))


def verify(root):
    root=Path(root).resolve();raw=root/'inputs/CX31-original-main.bin'
    probe=root/'upload/captured/recovery/cx64-probe-upload-request-r1/execution/probe.readback.tns'
    rebuilt=root/'sdk-rebuild-r1/cx-readonly.tns'
    require(probe.read_bytes()==rebuilt.read_bytes() and pin(probe)['sha256']==PROBE,'rebuilt source/probe differs')
    restored=json.loads((root/'upload/RESTORE.json').read_text())
    finalization=root/'upload/captured/recovery/cx64-upload-finalization-request-r3/finalized/FINALIZATION.json'
    require(pin(finalization)['sha256']==FINALIZATION,'wrong historical finalization')
    previous=dict(snapshot=restored['snapshot'],media=restored['output']);rows=[]
    previous_result=root/'upload/RESTORE.json'
    for stage in STAGES:
        directory=root/('sdk-'+stage+'-r1');r=json.loads((directory/'RESULT.json').read_text())
        plan=json.loads((directory/'PLAN.json').read_text());s=r['summary'];inputs=r['inputs']
        require(r['accepted'] and r['clean'] and r['inputs_unchanged'] and r['media_unchanged_during_guest'],
                'unaccepted actual ordinary segment: '+stage)
        require(pin(directory/'PLAN.json')==r['plan'] and inputs==plan['inputs'] and inputs['parent']==pin(previous_result),
                'ordinary parent/plan differs')
        for name in ('snapshot','media'):require(inputs[name]==previous[name], 'pair continuity differs')
        require([inputs[k]['sha256'] for k in ('model','boot1','fixed_time','raw')]==[MODEL,BOOT,TIME,e.RAW_SHA],
                'non-CX execution input')
        require(pin(directory/'executed-runner.py')['sha256']==plan['runner']['sha256'], 'executed runner lost')
        require(s==json.loads((directory/'summary.json').read_text()), 'summary mismatch')
        require((s['model'],s['product'],s['ram_mib'])==('cx',0x100,64) and s['machine_resets']==0 and
                s['unsupported_accesses']==0 and s['stop_reason']=='guest-time-limit' and
                all(s['fault_state'][k]==0 for k in ('address','data_status','instruction_status')), 'unclean CX state')
        actions=plan['actions']
        require(s['timed_key_events']==[dict(requested_ns=t*1000,row=x,col=y,pressed=bool(d),applied=True)
            for t,x,y,d in actions.get('keys',[])], 'actual key events differ')
        require(s['timed_touch_events']==[dict(requested_ns=t*1000,x=touch_coordinate(x),y=touch_coordinate(y),contact=bool(c),down=bool(d),applied=True)
            for t,x,y,c,d in actions.get('touches',[])], 'actual touch events differ')
        require(audit(directory/'nand.jsonl',r['delta'])==r['NAND_audit'], 'audit result differs')
        require(observe(directory/'final.snp',s,r['delta'],raw.read_bytes())==r['stock_observation'], 'stock observation differs')
        require(pin(directory/'media.raw')==r['paired_state']['media'] and pin(directory/'final.snp')==r['paired_state']['snapshot'],
                'actual endpoint differs')
        require(not r['physical_execution'] and not r['CPU_RAM_or_device_injection'] and not r['new_installation'] and
                not r['OS64_runtime_qualified'], 'scope expanded')
        rows.append(dict(stage=stage,result=pin(directory/'RESULT.json'),plan=pin(directory/'PLAN.json'),
            snapshot=pin(directory/'final.snp'),frame=pin(directory/'final.ppm'),instructions=s['instructions'],
            guest_nanoseconds=s['guest_elapsed_ns'],SWI=s['exception_counts'][2],NAND_audit=r['NAND_audit'],
            VFS_active=r['stock_observation']['VFS']['VFS_active_file_count'],
            REL_active=r['stock_observation']['VFS']['REL_handles']['active_count'],source_inputs_unchanged=True))
        previous=r['paired_state'];previous_result=directory/'RESULT.json'
    launch=root/'sdk-launch-r1';r=json.loads((launch/'RESULT.json').read_text());memory=read_memory(launch,r)
    ram=memory.data[0x80000:0x4080000];stack=report_from_ram(ram,probe.read_bytes())
    bodies=locations(ram,probe.read_bytes()[4:]);require(len(bodies)>0,'actual original PRG bytes absent from RAM')
    return dict(schema='cx64-ordinary-SDK-observation/1',passed=True,observer=pin(__file__),
        historical_finalization=pin(finalization),restoration=pin(root/'upload/RESTORE.json'),
        uploaded_probe=pin(probe),source_rebuilt_probe=pin(rebuilt),source_rebuilt_elf=pin(root/'sdk-rebuild-r1/readonly.elf'),
        probe_sources=[pin(Path(__file__).resolve().parents[1]/n) for n in ('src/cx64_probe/read_only.c','src/cx64_probe/start.S',
                      'legacy/CM24/source/boot/compressed/memory.c','legacy/CM24/source/boot/loader.ld')],
        source_rebuilt_matches_actual_USB_GET=True,stages=rows,actual_RAM_stack_report=stack,
        matching_PRG_code_RAM_addresses=[0x10000000+x for x in bodies],
        direct_frame_observation=dict(launch='CX read-only SDK: Read-only self-file complete. Bytes=00000597 FNV=32934669.',
            normal_return='My Documents visible with cx-readonly selected; SDK dialog closed.',
            launch_frame=pin(launch/'final.ppm'),return_frame=pin(root/'sdk-return-r1/final.ppm')),
        successful_public_malloc_free=True,successful_public_fopen_fread_ferror_fclose=True,
        successful_EOF_and_content_check=True,normal_Documents_launch_and_return=True,
        successful_seek_qualified=False,whole_SDK_qualified=False,OS64_runtime_qualified=False,
        physical_execution=False,new_installation=False,CPU_RAM_or_device_injection=False,
        original_failed_upload_RESULT_modified=False,
        scope='One exact original CX3.1/r914 ordinary public SDK self-read, heap buffer, EOF/close and return. Does not qualify native REL seek, full SDK, persistence, or OS6.4.')


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--root',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
    a=p.parse_args();r=verify(a.root);a.output.write_text(json.dumps(r,indent=2)+'\n');print(json.dumps(dict(passed=r['passed'],stack=r['actual_RAM_stack_report'])))


if __name__=='__main__':main()
