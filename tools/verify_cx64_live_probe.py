#!/usr/bin/env python3
"""Verify the actual ordinary CX live task guard, paired media and normal return."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
from run_cx64_ordinary_sdk import MODEL,BOOT,TIME,audit,observe
from verify_cx64_original_baseline import pin,require
from verify_cx64_ordinary_sdk import locations,read_memory
PROBE='f4e8be41b706500e2d9d78ecbbf2be433bdb95f67e45f6bda57b3e2a84ab8f1d'
STAGES=('upload','dismiss','launch','return')


def report_from_memory(memory,descriptor):
    ram=memory.data[0x80000:0x4080000]
    hits=locations(ram,struct.pack('<3I',0x43584c56,1,2))
    require(len(hits)==1 and hits[0]%4==0 and hits[0]+128<=len(ram),'unique complete live guard report absent')
    words=list(struct.unpack_from('<32I',ram,hits[0]));w=lambda a:struct.unpack('<I',memory.virtual(a,4))[0]
    require(words[3:5]==[0,0] and words[31]==1 and words[24:31]==[0]*7,'guard did not pass without unmount/remount')
    require(words[10:13]==[0x5107f,descriptor['fixed']['TTBR'],3] and words[9]&0x3f==0x13 and
        words[19]==words[9]&0xc0 and words[20]==0xc0,'actual guarded CPU profile differs')
    task=words[5];lo,hi,sp=words[6:9]
    require(w(task+12)==0x5441534b and [w(task+0x24),w(task+0x28)]==[lo,hi] and
        8192<=hi-lo<=128*1024 and lo+8192<=sp<=hi,'task or stack report differs from actual native task')
    stack_pages=[]
    for va in range(lo&~4095,(hi&~4095)+4096,4096):
        l1=w(descriptor['fixed']['TTBR']+4*(va>>20))
        require(l1&3==1 and (l1>>5)&15==0,'ordinary stack coarse page table changed')
        l2=w((l1&0xfffffc00)+4*((va>>12)&255))
        require(l2&3 in (1,2),'ordinary stack page kind changed')
        pa=((l2&0xffff0000)|(va&65535)) if l2&3==1 else ((l2&0xfffff000)|(va&4095))
        require(0x10000000<=pa<0x14000000,'original task stack outside CX RAM')
        stack_pages.append(dict(virtual=va,physical=pa))
    for custom in words[16:19]:
        require(w(custom+12)==0 and w(custom+28)==0x53454d41 and w(custom+40)==1 and
            w(custom+48)==w(custom+52)==0,'actual native custom mutex differs')
    require(words[22]==4<<((words[21]&7)+((words[21]>>3)&7))==64 and words[23]==0x101,'actual controller/ASIC differs')
    for row in descriptor['code_ranges']:
        require(hashlib.sha256(memory.virtual(row['address'],row['bytes'])).hexdigest()==row['sha256'],'original code changed')
    return dict(address=0x10000000+hits[0],words=words,task=task,stack_low=lo,stack_high=hi,stack_pointer=sp,
        stack_pages=stack_pages,memctl_config=words[21],calculated_RAM_MiB=words[22],ASIC_ID=words[23],
        status=0,detail=0,unmount_calls=0,remount_calls=0)


def verify(root,build):
    root=Path(root).resolve();build=Path(build).resolve();b=json.loads((build/'BUILD.json').read_text());descriptor=b['descriptor']
    for row in b['sources']:
        path=build/'sources'/Path(row['path']).relative_to(Path(__file__).resolve().parents[1])
        require(path.stat().st_size==row['bytes'] and hashlib.sha256(path.read_bytes()).hexdigest()==row['sha256'],'compiled captured source changed')
    for key in ('elf','artifact','header','pic_audit','code_header'):
        require(pin(b[key]['path'])==b[key],'compiled evidence changed')
    probe=Path(b['artifact']['path']).read_bytes();require(b['artifact']['sha256']==PROBE,'wrong compiled live probe')
    raw=Path(descriptor['raw']['path']).read_bytes();require(pin(descriptor['raw']['path'])==descriptor['raw'],'wrong original CX image')
    previous_path=root/'meta-return-r1/RESULT.json';previous=json.loads(previous_path.read_text())['paired_state'];rows=[]
    for name in STAGES:
        d=root/('live-'+name+'-r1');r=json.loads((d/'RESULT.json').read_text());p=json.loads((d/'PLAN.json').read_text());s=r['summary'];a=p['actions']
        require(r['accepted'] and r['clean'] and r['inputs_unchanged'] and r['media_unchanged_during_guest'],'unaccepted live task stage')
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
    launch=root/'live-launch-r1';r=json.loads((launch/'RESULT.json').read_text());memory=read_memory(launch,r)
    report=report_from_memory(memory,descriptor);bodies=locations(memory.data[0x80000:0x4080000],probe[4:])
    require(bodies,'compiled probe absent from actual RAM')
    require(all(x['VFS_active']==x['REL_active']==0 for x in rows if x['stage']in ('launch','return')),'native handle leak')
    return dict(schema='cx64-ordinary-live-task-observation/1',passed=True,observer=pin(__file__),
        build=pin(build/'BUILD.json'),probe=b['artifact'],source_rebuilt_matches_actual_USB_GET=True,
        stages=rows,actual_RAM_stack_report=report,matching_PRG_RAM_addresses=[0x10000000+x for x in bodies],
        actual_ordinary_task_guard_passed=True,normal_Documents_launch_and_return=True,
        native_preemption_unmount_mount_called=False,reset_called=False,filesystem_write_calls=False,
        private_resident_initialized=False,Launcher_handoff_qualified=False,OS64_runtime_qualified=False,
        physical_execution=False,CPU_RAM_or_device_injection=False)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('root','build','output'):p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();r=verify(a.root,a.build);a.output.write_text(json.dumps(r,indent=2)+'\n')
    print(json.dumps(dict(passed=r['passed'],report=r['actual_RAM_stack_report'])))
if __name__=='__main__':main()
