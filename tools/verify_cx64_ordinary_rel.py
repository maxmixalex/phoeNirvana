#!/usr/bin/env python3
"""Independently verify actual ordinary CX REL file/seek/return evidence."""
import argparse
import json
from pathlib import Path
import struct

import cx64_cold_evidence as e
from run_cx64_ordinary_sdk import MODEL, BOOT, TIME, observe, audit, touch_coordinate
from stock31_abi import extract
from verify_cx64_original_baseline import pin, require
from verify_cx64_ordinary_sdk import fnv, locations, read_memory

STAGES = ('upload','dismiss','launch','return')
FIELDS = ('magic','version','phase','open_fd','file_bytes','read_bytes','FNV1a32',
          'data_read_calls','EOF','seek_checks','close_result','reopen_fd',
          'reopen_prefix_matches','reclose_result','status','done')
PROBE = '6ee80e834f791d8575092814556798b5c60785533bce726674736e25d3684d16'


def report_from_ram(ram, probe):
    require(len(ram)==64<<20 and e.digest(probe)==PROBE,'wrong original CX REL RAM/probe')
    hits=locations(ram,struct.pack('<3I',0x43585246,1,2))
    require(len(hits)==1 and hits[0]%4==0 and hits[0]+64<=len(ram),'unique complete REL report absent')
    words=list(struct.unpack_from('<16I',ram,hits[0]))
    expected=[0x43585246,1,2,words[3],len(probe),len(probe),fnv(probe),
              (len(probe)+255)//256,1,31,0,words[11],1,0,0,1]
    require(words==expected and 0<=words[3]<10 and 0<=words[11]<10,'REL read/seek/reopen report unsuccessful')
    return dict(address=0x10000000+hits[0],words=words,fields=dict(zip(FIELDS,words)))


def verify(root, build):
    root=Path(root).resolve();build=Path(build).resolve()
    raw=root/'inputs/CX31-original-main.bin';build_result=json.loads((build/'BUILD.json').read_text())
    descriptor=extract(raw,'cx');require(build_result['descriptor']==descriptor,'wrong original REL binding')
    probe=build/'cx-readonly.tns';require(pin(probe)==build_result['artifact'] and pin(probe)['sha256']==PROBE,'wrong compiled probe')
    for item in build_result['sources']:require(pin(item['path'])==item,'rebuilt source changed')
    for key in ('elf','pic_audit','disassembly','header'):
        require(pin(build_result[key]['path'])==build_result[key],'build evidence changed')
    parent_path=root/'sdk-stable-r1/RESULT.json';parent=json.loads(parent_path.read_text())
    require(parent['accepted'] and parent['schema']=='cx64-ordinary-sdk-segment/1','wrong ordinary SDK parent')
    previous=parent['paired_state'];rows=[]
    for name in STAGES:
        directory=root/('rel-'+name+'-r1');r=json.loads((directory/'RESULT.json').read_text())
        plan=json.loads((directory/'PLAN.json').read_text());inputs=r['inputs'];summary=r['summary'];actions=plan['actions']
        require(r['accepted'] and r['clean'] and r['inputs_unchanged'] and r['media_unchanged_during_guest'],'unaccepted REL segment: '+name)
        require(pin(directory/'PLAN.json')==r['plan'] and inputs==plan['inputs'] and
                inputs['parent']==pin(parent_path),'ordinary parent/plan changed')
        require(all(inputs[k]==previous[k] for k in ('snapshot','media')),'paired-state continuity differs')
        require([inputs[k]['sha256'] for k in ('model','boot1','fixed_time','raw')]==[MODEL,BOOT,TIME,e.RAW_SHA],'non-CX execution input')
        require(pin(directory/'executed-runner.py')['sha256']==plan['runner']['sha256'],'executed runner changed')
        require(summary==json.loads((directory/'summary.json').read_text()),'summary differs')
        require((summary['model'],summary['product'],summary['ram_mib'])==('cx',0x100,64) and
                summary['machine_resets']==0 and summary['unsupported_accesses']==0 and
                all(summary['fault_state'][k]==0 for k in ('address','data_status','instruction_status')),'unclean CX state')
        require(summary['timed_key_events']==[dict(requested_ns=t*1000,row=x,col=y,pressed=bool(d),applied=True)
            for t,x,y,d in actions.get('keys',[])],'ordinary keys differ')
        require(summary['timed_touch_events']==[dict(requested_ns=t*1000,x=touch_coordinate(x),y=touch_coordinate(y),contact=bool(c),down=bool(d),applied=True)
            for t,x,y,c,d in actions.get('touches',[])],'ordinary touches differ')
        require(audit(directory/'nand.jsonl',r['delta'])==r['NAND_audit'],'NAND audit differs')
        require(observe(directory/'final.snp',summary,r['delta'],raw.read_bytes())==r['stock_observation'],'original service observation differs')
        require(pin(directory/'media.raw')==r['paired_state']['media'] and pin(directory/'final.snp')==r['paired_state']['snapshot'],'actual endpoint changed')
        require(actions['parent_frame_sha256']==pin(parent_path.parent/'final.ppm')['sha256'],'reviewed parent frame changed')
        if name=='upload':
            require(summary['stop_reason']=='usb-actions-complete' and inputs['probe']['sha256']==PROBE and
                (directory/'probe.readback.tns').read_bytes()==probe.read_bytes(),'USB GET differs from rebuilt source')
            expected=[dict(action=i,kind=kind,remote='/cx-readonly.tns',progress=100,finished=True,entries=[])
                      for i,kind in enumerate(('put-file','get-file'))]
            require(summary['usb_actions']==expected,'ordinary USB transcript differs')
        else:
            require(summary['stop_reason']=='guest-time-limit' and summary['usb_actions']==[] and
                    r['NAND_audit']['intents']==r['NAND_audit']['commits']==0,'unexpected read-only-stage write/USB')
        for key in ('physical_execution','CPU_RAM_or_device_injection','new_installation','OS64_runtime_qualified'):
            require(not r[key],'scope expanded')
        rows.append(dict(stage=name,result=pin(directory/'RESULT.json'),plan=pin(directory/'PLAN.json'),
            snapshot=pin(directory/'final.snp'),frame=pin(directory/'final.ppm'),instructions=summary['instructions'],
            guest_nanoseconds=summary['guest_elapsed_ns'],NAND_audit=r['NAND_audit'],
            VFS_active=r['stock_observation']['VFS']['VFS_active_file_count'],
            REL_active=r['stock_observation']['VFS']['REL_handles']['active_count']))
        previous=r['paired_state'];parent_path=directory/'RESULT.json'
    launch=root/'rel-launch-r1';r=json.loads((launch/'RESULT.json').read_text())
    ram=read_memory(launch,r).data[0x80000:0x4080000];report=report_from_ram(ram,probe.read_bytes())
    bodies=locations(ram,probe.read_bytes()[4:]);require(bodies,'compiled PRG code absent from live RAM')
    require(all(x['VFS_active']==x['REL_active']==0 for x in rows if x['stage'] in ('launch','return')),'probe leaked original file handle')
    return dict(schema='cx64-ordinary-native-REL-observation/1',passed=True,observer=pin(__file__),
        build=pin(build/'BUILD.json'),probe=pin(probe),descriptor=descriptor,
        initial_parent=pin(root/'sdk-stable-r1/RESULT.json'),stages=rows,actual_RAM_stack_report=report,
        matching_PRG_code_RAM_addresses=[0x10000000+x for x in bodies],
        source_rebuilt_matches_actual_USB_GET=True,
        successful_native_open_read_EOF_seek_close_reopen=True,
        seek_modes_checked=['SEEK_SET','SEEK_CUR','SEEK_END'],
        seek_content_checks=['last 16 bytes','last 8 bytes after CUR','first 32 bytes after SET','first 32 bytes after reopen'],
        direct_frame_observation=dict(launch='CX native REL: Bytes=000007df FNV=884d659e Status=00000000.',
            normal_return='My Documents with cx-readonly selected after Enter closes the report.',
            launch_frame=pin(launch/'final.ppm'),return_frame=pin(root/'rel-return-r1/final.ppm')),
        normal_Documents_launch_and_return=True,probe_file_writes=False,
        upload_writes_confined_to_emulated_COW_media=True,whole_SDK_qualified=False,
        native_mount_unmount_flush_qualified=False,resident_physical_closure_qualified=False,
        OS64_runtime_qualified=False,physical_execution=False,CPU_RAM_or_device_injection=False,new_installation=False,
        scope='Original CX3.1/r914 real ordinary task: exact native REL read-only open/read/EOF/SET-CUR-END seek/close/reopen and UI return. No resident or OS6.4 execution qualification.')


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('root','build','output'):p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args();r=verify(a.root,a.build);a.output.write_text(json.dumps(r,indent=2)+'\n')
    print(json.dumps(dict(passed=r['passed'],stack=r['actual_RAM_stack_report'])))


if __name__=='__main__':main()
