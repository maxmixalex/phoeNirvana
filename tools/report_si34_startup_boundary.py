#!/usr/bin/env python3
"""Inspect the real ordinary-Launcher stop after native POSIX initialization.

Read-only physical fields are tied to the exact CM24 original instructions.
This observes a stopped past state; it neither grants a future lease nor runs
startup recovery. The only stop is the original instruction1002f528.
"""
import argparse,json,struct,sys
from pathlib import Path
from si34_cm24_return import pin,check,sha,RAW_SHA
from si34_reset_memory import RAM
sys.path.insert(0,str(Path(__file__).resolve().parent/'si34_launcher_handoff'))
from read_stock_vfs import read_ram
from build_si34_boot_recovery import GUARDS

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('run','raw','output'):p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();r=json.loads(a.run.read_text());raw=a.raw.read_bytes()
    check(sha(raw)==RAW_SHA and r['model_segment_accepted'] and r['native_observation_stop_before_pc']==0x1002f528,'exact successful natural boundary stop')
    sn=r['paired_state']['snapshot'];check(pin(sn['path'])==sn,'snapshot differs')
    summary=r['summary'];check(summary['pc']==0x1002f528 and summary['registers'][0]==0 and summary['cpsr']&0xff==0x13,'original native init did not return success in normal ARM SVC')
    data,layout=read_ram(sn['path'],summary);m=RAM(data);half=lambda a:struct.unpack('<H',m.physical(a,2))[0]
    ranges=[]
    for lo,hi in GUARDS:
        body=raw[lo-0x10000000:hi-0x10000000];check(m.physical(lo,hi-lo)==body,'native boundary source bytes changed')
        ranges.append(dict(start=hex(lo),end=hex(hi),bytes=hi-lo,sha256=sha(body),snapshot_equal=True))
    task=m.u32(0x1149a060);execute=m.u32(0x1149a068)
    check(task==execute and m.u32(task+12)==0x5441534b and m.u32(task+0x5c)==0x1002f474,'actual GUI TCB identity')
    def mutex(ptr):
        check(m.u32(ptr+28)==0x53454d41,'native mutex semaphore identity')
        return dict(address=hex(ptr),held=m.u32(ptr+12),count=m.u32(ptr+40),waiters=m.u32(ptr+48),queue=m.u32(ptr+52))
    table=m.u32(0x11415e1c);entries=m.u32(table+4);capacity=half(table+8);check(0<capacity<=128,'REL capacity bound')
    handles=[]
    for i in range(capacity):
        e=entries+0x368*i
        if m.u32(e+0x35c):handles.append(dict(slot=i,address=hex(e),owner=hex(m.u32(e+0x364)),name=m.physical(e+0x254,256).split(b'\0')[0].decode(errors='replace')))
    sems=[]
    for i in range(8):
        s=0x114ccaf8+40*i;check(m.u32(s+12)==0x53454d41,'VFS semaphore identity')
        sems.append(dict(index=i,count=m.u32(s+24),waiters=m.u32(s+32),queue=m.u32(s+36)))
    drive=m.u32(0x11415f24);mount=0x114cc7d8
    check(m.u32(mount)==0x114cc29c and m.u32(mount+12)==1 and m.u32(mount+16)==1 and
          half(mount+20)==0 and half(mount+22)==half(drive+0x21c) and m.u32(drive+0x10)==0x55aaaa55,'A/REL mount identity')
    result=dict(schema='si34-native-startup-boundary-observation/1',run=pin(a.run),original=pin(a.raw),snapshot=sn,paired_NAND=r['paired_state']['NAND'],
        native_original_code_equal=ranges,snapshot_layout=layout,stop_pc=hex(summary['pc']),original_init_return=summary['registers'][0],
        cpsr=hex(summary['cpsr']),TTBR=hex(summary['ttbr']),instructions=summary['instructions'],
        task=dict(pointer=hex(task),execute=hex(execute),name=m.physical(task+16,8).split(b'\0')[0].decode(),entry=hex(m.u32(task+0x5c)),
            status=m.physical(task+0x18,1)[0],preemption=m.physical(task+0x1b,1)[0],suspend_context=m.physical(task+0x5a,1)[0],protection=m.u32(task+0x38)),
        global_protect=[m.u32(0x1149a558),m.u32(0x1149a55c)],documents_path=m.physical(0x113cf3b4,256).split(b'\0')[0].decode(errors='replace'),
        ready_event_bits=m.u32(0x11458c18),logger_backing=m.u32(0x114fb63c),logger_opened=m.u32(0x114fb640),logger_stream_flag=m.u32(0x113d6670),
        A_mount=dict(address=hex(mount),ops=hex(m.u32(mount)),refs=m.u32(mount+16),handle=half(mount+22),generation=m.u32(mount+28)),
        native_VFS_semaphores=sems,REL_table=dict(capacity=capacity,active_handles=handles,mutex=mutex(m.u32(table))),
        REL_drive=dict(address=hex(drive),owner=hex(m.u32(drive+0x14)),depth=m.u32(drive+0x18),mutex=mutex(m.u32(drive))),
        REL_list_mutex=mutex(m.u32(0x11415f1c)),REL_serial_mutex=mutex(m.u32(0x11415f20)),
        guest_PC_or_memory_injected=False,original_POSIX_init_naturally_executed=True,lease_acquired=False,startup_recovery_executed=False,all_clients_blocked_proved=False,
        finding='The Documents path global is not initialized yet; A root and the ordinary native file/lease primitives are the candidate recovery scope.',
        whole_system_accepted=False,physical_execution=False,tool=pin(__file__))
    check(result['documents_path']=='' and not result['logger_backing'] and not result['logger_opened'] and not handles,'early boundary differs from observed design premise')
    check(not(result['ready_event_bits']&2) and all(x['count']==1 and not x['waiters'] and not x['queue']for x in sems),'filesystem readiness already published or locks contended')
    a.output.parent.mkdir(parents=True,exist_ok=True);check(not a.output.exists(),'new report required');a.output.write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps(dict(report=pin(a.output),documents_path='',active_REL_handles=len(handles),capacity=capacity)))

if __name__=='__main__':main()
