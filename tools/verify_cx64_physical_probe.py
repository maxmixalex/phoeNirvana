#!/usr/bin/env python3
"""Verify original CX ordinary metadata calls and its real object/report chain."""
import argparse
import json
from pathlib import Path
import struct

from cx64_physical_observer import observe as physical_observe
from run_cx64_ordinary_sdk import MODEL, BOOT, TIME, audit, observe
from verify_cx64_original_baseline import pin, require
from verify_cx64_ordinary_sdk import locations, read_memory

PROBE='d65fcb33d40fd28dcabc2e0dd9f278c7216dc919d5d9bd1a4904e2267ee7218b'
STAGES=('upload','dismiss','launch','return')
FIELDS=('magic','version','phase','status','capacity_bytes','disk_info_result','page_bytes','geometry_result',
        'geometry_sectors','original_disk_sectors','VBF_slot','VBF_object','FIM','FML','NTM_interface_matches','done')


def report_from_ram(ram,objects,descriptor):
    require(len(ram)==64<<20,'wrong CX RAM')
    hits=locations(ram,struct.pack('<3I',0x4358504d,1,2))
    require(len(hits)==1 and hits[0]%4==0 and hits[0]+64<=len(ram),'unique complete metadata report absent')
    words=list(struct.unpack_from('<16I',ram,hits[0]));vbf=bytes.fromhex(objects['objects']['VBF']['hex'])
    capacity=struct.unpack_from('<I',vbf,4)[0];page=struct.unpack_from('<H',vbf,0x14)[0]
    sectors=objects['native_disk_geometry'][4]
    expected=[0x4358504d,1,2,0,capacity,0,page,1,sectors,sectors,descriptor['entries']['VBF_SLOT']['address'],
              objects['objects']['VBF']['address'],objects['objects']['FIM']['address'],objects['objects']['FML']['address'],1,1]
    require(words==expected and capacity>0 and page==2048 and 0<sectors<=capacity//2048,'metadata result differs from actual original objects')
    return dict(address=0x10000000+hits[0],words=words,fields=dict(zip(FIELDS,words)))


def verify(root,build):
    root=Path(root).resolve();build=Path(build).resolve();b=json.loads((build/'BUILD.json').read_text());descriptor=b['descriptor']
    for row in b['sources']:require(pin(row['path'])==row,'compiled source changed')
    for key in ('elf','artifact','header','pic_audit','selected_physical_component_object'):
        require(pin(b[key]['path'])==b[key],'compiled evidence changed')
    probe=Path(b['artifact']['path']).read_bytes();require(b['artifact']['sha256']==PROBE,'wrong compiled metadata probe')
    raw=Path(descriptor['raw']['path']).read_bytes();require(pin(descriptor['raw']['path'])==descriptor['raw'],'wrong original CX image')
    previous_path=root/'rel-return-r1/RESULT.json';previous=json.loads(previous_path.read_text())['paired_state'];rows=[]
    for name in STAGES:
        d=root/('meta-'+name+'-r1');r=json.loads((d/'RESULT.json').read_text());p=json.loads((d/'PLAN.json').read_text());s=r['summary'];a=p['actions']
        require(r['accepted'] and r['clean'] and r['inputs_unchanged'] and r['media_unchanged_during_guest'],'unaccepted metadata stage')
        require(pin(d/'PLAN.json')==r['plan'] and r['inputs']==p['inputs'] and r['inputs']['parent']==pin(previous_path),'parent/plan changed')
        require(all(r['inputs'][k]==previous[k]for k in ('snapshot','media')),'paired-state discontinuity')
        require([r['inputs'][k]['sha256']for k in ('model','boot1','fixed_time','raw')]==[MODEL,BOOT,TIME,descriptor['raw']['sha256']],'wrong platform inputs')
        require(pin(d/'executed-runner.py')['sha256']==p['runner']['sha256'] and s==json.loads((d/'summary.json').read_text()),'executed source/summary changed')
        require((s['model'],s['product'],s['ram_mib'])==('cx',0x100,64) and s['machine_resets']==s['unsupported_accesses']==0 and
            all(s['fault_state'][k]==0 for k in ('address','data_status','instruction_status')),'unclean original CX state')
        require(s['timed_key_events']==[dict(requested_ns=t*1000,row=x,col=y,pressed=bool(v),applied=True)for t,x,y,v in a.get('keys',[])] and
                not s['timed_touch_events'],'actual ordinary UI events differ')
        require(a['parent_frame_sha256']==pin(previous_path.parent/'final.ppm')['sha256'],'reviewed frame changed')
        require(audit(d/'nand.jsonl',r['delta'])==r['NAND_audit'],'NAND audit changed')
        require(observe(d/'final.snp',s,r['delta'],raw)==r['stock_observation'],'original service state differs')
        require(pin(d/'media.raw')==r['paired_state']['media'] and pin(d/'final.snp')==r['paired_state']['snapshot'],'endpoint changed')
        if name=='upload':
            require(s['stop_reason']=='usb-actions-complete' and r['inputs']['probe']['sha256']==PROBE and
                (d/'probe.readback.tns').read_bytes()==probe,'actual uploaded/GET bytes differ')
            require(s['usb_actions']==[dict(action=i,kind=k,remote='/cx-readonly.tns',progress=100,finished=True,entries=[])
                for i,k in enumerate(('put-file','get-file'))],'ordinary USB transcript differs')
        else:require(s['stop_reason']=='guest-time-limit' and not s['usb_actions'],'unexpected stop/USB')
        for k in ('physical_execution','CPU_RAM_or_device_injection','new_installation','OS64_runtime_qualified'):require(not r[k],'scope expanded')
        rows.append(dict(stage=name,result=pin(d/'RESULT.json'),snapshot=pin(d/'final.snp'),frame=pin(d/'final.ppm'),
            NAND_audit=r['NAND_audit'],VFS_active=r['stock_observation']['VFS']['VFS_active_file_count'],REL_active=r['stock_observation']['VFS']['REL_handles']['active_count']))
        previous=r['paired_state'];previous_path=d/'RESULT.json'
    launch=root/'meta-launch-r1';r=json.loads((launch/'RESULT.json').read_text());memory=read_memory(launch,r)
    objects=physical_observe(memory,descriptor,raw);ram=memory.data[0x80000:0x4080000];report=report_from_ram(ram,objects,descriptor)
    # Original capacity's success result is exactly VBF object +4. Retain the
    # actual helper bytes as an independent basis for the expected report.
    helper=memory.virtual(0x1038dd20,40);require(helper==raw[0x38dd20:0x38dd48] and
        struct.unpack_from('<I',helper,20)[0]==0xe5933004,'original capacity helper changed')
    bodies=locations(ram,probe[4:]);require(bodies,'compiled probe absent from actual RAM')
    require(all(x['VFS_active']==x['REL_active']==0 for x in rows if x['stage']in ('launch','return')),'file handle remains active')
    return dict(schema='cx64-ordinary-physical-metadata-observation/1',passed=True,observer=pin(__file__),build=pin(build/'BUILD.json'),
        probe=b['artifact'],source_rebuilt_matches_actual_USB_GET=True,stages=rows,actual_RAM_stack_report=report,
        actual_original_objects=objects,matching_PRG_code_RAM_addresses=[0x10000000+x for x in bodies],
        capacity_helper=dict(address=0x1038dd20,bytes=40,hex=helper.hex()),
        successful_original_capacity_disk_info_geometry=True,normal_Documents_launch_and_return=True,
        launch_NAND_mutations_present=True,launch_mutation_cause_attributed=False,
        mutation_scope='All observed program/erase effects are retained on the task-owned emulator COW media. Probe source calls only metadata services; the full ordinary launch is not a zero-write segment.',
        native_create_destroy_mount_flush_qualified=False,selected_physical_component_executed=False,
        resident_lifecycle_qualified=False,OS64_runtime_qualified=False,physical_execution=False,CPU_RAM_or_device_injection=False)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('root','build','output'):p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args();r=verify(a.root,a.build);a.output.write_text(json.dumps(r,indent=2)+'\n');print(json.dumps(dict(passed=r['passed'],report=r['actual_RAM_stack_report'])))


if __name__=='__main__':main()
