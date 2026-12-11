#!/usr/bin/env python3
"""Independently verify the original CX native VFS detach/remount UI cycle."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
from run_cx64_ordinary_sdk import MODEL,BOOT,TIME,audit,observe
from verify_cx64_original_baseline import pin,require
from verify_cx64_ordinary_sdk import locations,read_memory
PROBE='0b8b49f10a892e207a4c99d2f88710410d3565b162ba4875d3991aa836be28cf'
STAGES=('upload','dismiss','launch','return')


def report_from_memory(m,d):
    ram=m.data[0x80000:0x4080000];hits=locations(ram,struct.pack('<3I',0x43584359,1,2))
    require(len(hits)==1 and hits[0]%4==0 and hits[0]+128<=len(ram),'unique native cycle report absent')
    words=list(struct.unpack_from('<32I',ram,hits[0]));w=lambda a:struct.unpack('<I',m.virtual(a,4))[0]
    require(words[3:5]==[0,0] and words[19:27]==[10,1,0,1,1,0,1,6] and
        words[30:]==[0,1],'native detach/remount or restoring state failed')
    require(words[9]&0x3f==0x13 and words[10:13]==[0x5107f,d['fixed']['TTBR'],3] and
        words[9]&0xc0==words[29]&0xc0,'native CPU or IRQ restoration differs')
    task=words[5];require(w(task+12)==0x5441534b and m.virtual(task+0x1b,1)==b'\x01','task/preemption restoration differs')
    require(w(task+0x24)==words[6] and w(task+0x28)==words[7] and words[6]+8192<=words[8]<=words[7],'actual stack range differs')
    require(w(d['fixed']['DRIVE_HEAD'])==words[27] and w(words[27]+8)==words[28] and
        w(words[27]+0x220)==1,'remounted native drive differs')
    require(w(d['fixed']['TABLE_SLOT'])==words[15] and w(words[15])==words[16],'native handle table ownership changed')
    for p in words[16:19]:require(w(p+12)==0 and w(p+28)==0x53454d41 and w(p+40)==1 and w(p+48)==w(p+52)==0,'native custom mutex not restored')
    for row in d['code_ranges']:require(hashlib.sha256(m.virtual(row['address'],row['bytes'])).hexdigest()==row['sha256'],'original code changed')
    return dict(address=0x10000000+hits[0],words=words,task=task,status=0,stage=6,original_preemption=10,
        unmount_called=1,unmount_result=0,detached_verified=True,remount_called=1,remount_result=0,
        restored_verified=True,old_drive=words[13],new_drive=words[27],old_volume=words[14],new_volume=words[28],
        original_IRQ_mask=words[9]&0xc0,final_IRQ_mask=words[29]&0xc0)


def verify(root,build):
    root=Path(root).resolve();build=Path(build).resolve();b=json.loads((build/'BUILD.json').read_text());descriptor=b['descriptor']
    for row in b['sources']:
        path=build/'sources'/Path(row['path']).relative_to(Path(__file__).resolve().parents[1])
        require(path.stat().st_size==row['bytes'] and hashlib.sha256(path.read_bytes()).hexdigest()==row['sha256'],'compiled captured source changed')
    for key in ('elf','artifact','header','pic_audit','code_header'):
        require(pin(b[key]['path'])==b[key],'compiled evidence changed')
    probe=Path(b['artifact']['path']).read_bytes();require(b['artifact']['sha256']==PROBE,'wrong compiled live probe')
    raw=Path(descriptor['raw']['path']).read_bytes();require(pin(descriptor['raw']['path'])==descriptor['raw'],'wrong original CX image')
    previous_path=root/'live-return-r1/RESULT.json';previous=json.loads(previous_path.read_text())['paired_state'];rows=[]
    for name in STAGES:
        d=root/('cycle-'+name+'-r1');r=json.loads((d/'RESULT.json').read_text());p=json.loads((d/'PLAN.json').read_text());s=r['summary'];a=p['actions']
        require(r['accepted'] and r['clean'] and r['inputs_unchanged'] and r['media_unchanged_during_guest'],'unaccepted native VFS cycle stage')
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
    launch=root/'cycle-launch-r1';r=json.loads((launch/'RESULT.json').read_text());m=read_memory(launch,r)
    report=report_from_memory(m,descriptor);bodies=locations(m.data[0x80000:0x4080000],probe[4:])
    require(bodies,'compiled native cycle probe absent from actual RAM')
    require(all(x['VFS_active']==x['REL_active']==0 for x in rows if x['stage']in('launch','return')),'active handle remains')
    require(b['calls_native_preemption'] and b['calls_unmount_or_mount'] and not b['calls_reset'],'build lifecycle scope differs')
    return dict(schema='cx64-ordinary-native-VFS-cycle/1',passed=True,observer=pin(__file__),build=pin(build/'BUILD.json'),
        probe=b['artifact'],source_rebuilt_matches_actual_USB_GET=True,stages=rows,actual_RAM_stack_report=report,
        matching_PRG_RAM_addresses=[0x10000000+x for x in bodies],normal_Documents_launch_and_return=True,
        original_native_preemption_unmount_remount_executed=True,original_scheduling_and_IRQ_restored=True,
        launch_NAND_commits=rows[2]['NAND_audit']['commits'],reset_called=False,filesystem_write_calls=False,
        uncertain_CX_context_path_executed=False,private_resident_initialized=False,
        Launcher_handoff_qualified=False,OS64_runtime_qualified=False,physical_execution=False,CPU_RAM_or_device_injection=False)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in('root','build','output'):p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();r=verify(a.root,a.build);a.output.write_text(json.dumps(r,indent=2)+'\n')
    print(json.dumps(dict(passed=r['passed'],report=r['actual_RAM_stack_report'])))
if __name__=='__main__':main()
