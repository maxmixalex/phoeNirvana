#!/usr/bin/env python3
"""Read retained stock-OS VFS/REL state from an exact model snapshot.

No guest runs, state changes, raw RAM files, or NAND materialization. Structure
offsets are tied to the pinned original3.1 instructions and the PN0106 x86_64
snapshot layout. This reports a past endpoint, not a current ownership lease.
"""
import argparse
import gzip
import hashlib
import json
from pathlib import Path
import struct

RAW_SHA='c4adaaf100a51a015587ed788f32fad77c4452dca1cc94ca644db08de5a3477d'
BASE=0x10000000
RAM_BYTES=32*1024*1024
CODE_RANGES={
    'REL_registration_constructor':(0x10397a3c,0x10397bc0),
    'VFS_unmount':(0x1036c0b8,0x1036c20c),
    'REL_unmount':(0x10395004,0x103950d0),
    'REL_drive_unmount':(0x103b3028,0x103b3160),
    'REL_open_handle_count':(0x1039ab6c,0x1039ac5c),
    'REL_volume_commit_dispatch':(0x10399f98,0x1039a01c),
    'VFS_file_flush':(0x1036aeb0,0x1036aef4),
    'VFS_lock_adapters':(0x1036d844,0x1036d870),
    'native_preemption_control':(0x10271dd4,0x10271e84),
    'REL_global_list_lock':(0x103b264c,0x103b269c),
    'REL_drive_lock':(0x103b28b8,0x103b29c8),
    'REL_custom_mutex_obtain':(0x103b2224,0x103b2284),
    'native_checked_semaphore_obtain':(0x103b8878,0x103b88dc),
    'native_suspend_context_check':(0x103b8b70,0x103b8bb0),
}


def check(ok,message):
    if not ok:raise ValueError(message)


def pin(path):
    path=Path(path).resolve(strict=True)
    h=hashlib.sha256()
    with path.open('rb')as stream:
        for block in iter(lambda:stream.read(65536),b''):h.update(block)
    return dict(path=str(path),bytes=path.stat().st_size,sha256=h.hexdigest())


def exact(stream,n):
    data=stream.read(n);check(len(data)==n,'short snapshot');return data


def read_ram(path,summary):
    with gzip.open(path,'rb')as stream:
        header=exact(stream,1064)
        check(struct.unpack_from('<II',header)==(0xcafebee0,0x504e0106),'unsupported snapshot ABI')
        nand=exact(stream,4232)
        check((struct.unpack_from('<H',nand,2)[0],nand[4],struct.unpack_from('<I',nand,8)[0])==
              (2112,6,65536),'snapshot NAND geometry')
        flags=nand[49:49+2048]
        check(set(flags)<={0,1} and not any(flags[1024:]),'modified block flags')
        extension=struct.unpack('<4I',exact(stream,16))
        check(extension[:2]==(0x31434e50,1) and extension[2]<=5 and extension[3]==0,'NAND extension')
        blocks=sum(flags)
        for _ in range(blocks):exact(stream,135168)
        # arm_state is packed/aligned4:204B on the retained x86_64 model;
        # cpu_events follows as4B, then memory_suspend writes sdram_size.
        cpu=exact(stream,208)
        check(list(struct.unpack_from('<16I',cpu))==summary['registers'],'snapshot CPU/summary differs')
        control,ttbr=struct.unpack_from('<2I',cpu,72)
        check(control==summary['control'] and ttbr==summary['ttbr'],'snapshot CP15/summary differs')
        check(struct.unpack('<I',exact(stream,4))[0]==RAM_BYTES,'snapshot RAM size')
        exact(stream,0x80000) # mem_areas[0], Boot1 precedes SDRAM in mem_and_flags.
        ram=exact(stream,RAM_BYTES)
        tail=0
        while True:
            block=stream.read(65536)
            if not block:break
            tail+=len(block);check(tail<40*1024*1024,'unbounded snapshot tail')
        return ram,dict(control=control,ttbr=ttbr,cpu_events=struct.unpack_from('<I',cpu,204)[0],
            overlay_blocks=blocks,NAND_extension=list(extension),identity_tag_hex=header[1032:].hex(),
            gzip_trailer_verified=True,RAM_materialized_to_file=False)


class Memory:
    def __init__(self,ram,ttbr):self.ram,self.ttbr=ram,ttbr&~0x3fff
    def physical(self,address,n):
        check(BASE<=address<=BASE+len(self.ram)-n,'physical RAM bounds')
        return self.ram[address-BASE:address-BASE+n]
    def p32(self,address):return struct.unpack('<I',self.physical(address,4))[0]
    def pa(self,address):
        l1=self.p32(self.ttbr+4*(address>>20));kind=l1&3
        if kind==2:return (l1&0xfff00000)|(address&0xfffff)
        check(kind==1,'unsupported/nonresident VFS first-level mapping')
        l2=self.p32((l1&0xfffffc00)+4*((address>>12)&255))
        check(l2&3 in (2,3),'unsupported VFS small page')
        return (l2&0xfffff000)|(address&4095)
    def read(self,address,n):
        check(0<=n<=4096,'bounded VFS field read')
        out=bytearray()
        while n:
            take=min(n,4096-(address&4095));out.extend(self.physical(self.pa(address),take))
            address+=take;n-=take
        return bytes(out)
    def u32(self,a):return struct.unpack('<I',self.read(a,4))[0]
    def u16(self,a):return struct.unpack('<H',self.read(a,2))[0]
    def u8(self,a):return self.read(a,1)[0]


def inspect(memory,raw):
    source32=lambda a:struct.unpack_from('<I',raw,a-BASE)[0]
    m=memory;code={}
    def semaphore(a):
        check(a!=0 and m.u32(a+12)==0x53454d41,'unexpected native semaphore identity')
        return dict(va=a,name_hex=m.read(a+16,8).hex(),count=m.u32(a+24),
            fifo=m.u8(a+28),waiters=m.u32(a+32),wait_queue=m.u32(a+36))
    def custom_mutex(a):
        check(a!=0,'missing REL custom mutex')
        return dict(va=a,name_hex=m.read(a,8).hex(),held_count=m.u32(a+12),native=semaphore(a+16))
    for name,(lo,hi)in CODE_RANGES.items():
        original=raw[lo-BASE:hi-BASE];actual=m.read(lo,hi-lo)
        check(actual==original,'stock function differs: '+name)
        code[name]=dict(va=lo,bytes=hi-lo,sha256=hashlib.sha256(actual).hexdigest(),actual_snapshot_equal=True)
    registry=source32(0x1036d0f8);mounts=source32(0x1036d410)
    descriptors=source32(0x1036e07c);locks=source32(0x1036d854)
    table_slot=source32(0x103950c8);table=m.u32(table_slot)
    drivers=[]
    for i in range(10):
        a=registry+i*0x88
        if m.u32(a+8)&1:
            drivers.append(dict(va=a,name_hex=m.read(a,8).hex(),flags=m.u32(a+8),refs=m.u32(a+12),
                init=m.u32(a+0x14),mount=m.u32(a+0x18),unmount=m.u32(a+0x1c),
                close=m.u32(a+0x34),flush=m.u32(a+0x4c)))
    volumes=[]
    for i in range(10):
        a=mounts+i*40
        if m.u32(a+12)&1:
            volumes.append(dict(va=a,ops=m.u32(a),driver=m.u32(a+4),device=m.u32(a+8),
                flags=m.u32(a+12),mount_refs=m.u32(a+16),letter_index=m.u16(a+20),
                REL_drive_id=m.u16(a+22),cookie=m.u32(a+28),name_hex=m.read(a+32,8).hex()))
    fds=[]
    for i in range(10):
        a=descriptors+i*16;words=struct.unpack('<4I',m.read(a,16))
        fds.append(dict(slot=i,va=a,native_fd=words[0],volume=words[1],flags=words[2],cookie=words[3],active=bool(words[2]&1)))
    semaphores=[]
    for i in range(8):
        a=locks+i*40
        semaphores.append(dict(index=i,**semaphore(a)))
    check(table!=0,'missing REL handle table')
    entries=m.u32(table+4);count=m.u16(table+8)
    check(entries and 0<count<=1024,'REL handle table bounds')
    rel=[]
    for i in range(count):
        a=entries+i*0x368;used=m.u32(a+0x35c)
        if used:rel.append(dict(slot=i,va=a,in_use=used,drive=m.u16(a+0x358)))
    drive_head_slot=source32(0x103b2e7c);a=m.u32(drive_head_slot);drives=[];seen=set()
    while a:
        check(a not in seen and len(drives)<16,'REL drive list cycle/bound');seen.add(a)
        drives.append(dict(va=a,next=m.u32(a+4),volume=m.u32(a+8),flags=m.u16(a+12),
            id=m.u16(a+0x21c),refs=m.u32(a+0x220),mutex=custom_mutex(m.u32(a)),
            field_0x224_unclassified=m.u32(a+0x224)))
        a=m.u32(a+4)
    current_slot=source32(0x10271e74);current=m.u32(current_slot)
    task=dict(slot=current_slot,pointer=current,execute_slot=source32(0x10271e78),
        execute_pointer=m.u32(source32(0x10271e78)))
    if current:
        task.update(magic=m.u32(current+12),suspend_context_byte_0x5a=m.u8(current+0x5a),
            status=m.u8(current+0x18),priority=m.u8(current+0x1a),preemption=m.u8(current+0x1b),
            stack_low=m.u32(current+0x24),stack_high=m.u32(current+0x28),protection=m.u32(current+0x38))
    return dict(code_identity=code,registered_drivers=drivers,mounted_volumes=volumes,VFS_file_descriptors=fds,
        VFS_active_file_count=sum(x['active']for x in fds),VFS_semaphores=semaphores,
        REL_handle_table=dict(slot=table_slot,va=table,mutex=custom_mutex(m.u32(table)),entries=entries,capacity=count,
            active_count=len(rel),active_handles=rel),REL_drives=drives,current_task=task,
        REL_global_mutexes=dict(list=custom_mutex(m.u32(source32(0x103b2670))),
            serial=custom_mutex(m.u32(source32(0x103b29c4)))),
        structure_label_correction='The earlier /1 report called drive+0x224 lock without verified use; original103b28b8 takes the custom mutex from drive+0. The +0x224 field is now explicitly unclassified.',
        live_handoff_ready=False,interpretation='Past stopped snapshot only. Zero observed handles and uncontented locks do not grant a future ordinary PRG exclusive ownership or prove every application cache is durable.')


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--stock-result',type=Path,required=True)
    parser.add_argument('--raw',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args();parent=json.loads(args.stock_result.read_text())
    check(parent['schema']=='si34-stock-lifecycle-result/1' and parent['clean_model_segment'],'stock parent result')
    snapshot=parent['paired_state']['snapshot'];before=[pin(args.stock_result),pin(snapshot['path']),pin(args.raw)]
    check(before[1]==snapshot and before[2]['sha256']==RAW_SHA and before[2]['bytes']==11513568,'source identity')
    raw=args.raw.read_bytes();ram,format_info=read_ram(snapshot['path'],parent['summary'])
    fields=inspect(Memory(ram,format_info['ttbr']),raw)
    check(before==[pin(args.stock_result),pin(snapshot['path']),pin(args.raw)],'input changed')
    result=dict(schema='si34-stock-VFS-snapshot-read/2',inputs=before,format=format_info,fields=fields,
        sources_unchanged=True,guest_execution=False,NAND_read_or_write=False,large_file_created=False,
        physical_execution=False,tool=pin(Path(__file__)))
    args.output.parent.mkdir(parents=True,exist_ok=True)
    with args.output.open('x')as stream:stream.write(json.dumps(result,indent=2)+'\n')
    print(json.dumps(dict(report=pin(args.output),VFS_active_files=fields['VFS_active_file_count'],
        REL_active_files=fields['REL_handle_table']['active_count'],volumes=fields['mounted_volumes'],
        drives=fields['REL_drives'],task=fields['current_task'])))


if __name__=='__main__':
    main()
