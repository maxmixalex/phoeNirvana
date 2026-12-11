#!/usr/bin/env python3
"""Pin metrics, Display-yield, and retained blit-source obligations, read-only.

This is deliberately not a claim that a semaphore name proves ownership, that
all callbacks are synchronous, or that a normal return proves exception closure.
"""
import argparse
import array
import hashlib
import json
from pathlib import Path
import struct

from si34_memory_fontbanks import BASE,FONT_START,FONT_END,font_records,pin,require
from si34_memory_font_render import ENDPOINT_SHA
from verify_si2_runtime_state import Snapshot


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    for n in ('raw','snapshot','output'):ap.add_argument('--'+n,type=Path,required=True)
    a=ap.parse_args();raw=a.raw.read_bytes();fonts=font_records(raw)
    require(pin(a.snapshot)['sha256']==ENDPOINT_SHA,'accepted owner endpoint')
    from capstone import Cs,CS_ARCH_ARM,CS_MODE_ARM
    md=Cs(CS_ARCH_ARM,CS_MODE_ARM);md.skipdata=True
    snap=Snapshot(a.snapshot,dict(nand=4232,arm=204,cpu_events=4))
    ram=b''.join(snap.physical(BASE+i,65536) for i in range(0,32<<20,65536));snap.finish()
    word=lambda address:struct.unpack_from('<I',raw,address-BASE)[0]
    live=lambda address:struct.unpack_from('<I',ram,address-BASE)[0]
    def ins(address):
        i=next(md.disasm(raw[address-BASE:address-BASE+4],address))
        return dict(address=address,word=hex(word(address)),mnemonic=i.mnemonic,operands=i.op_str)
    fields={0x7c:[0x103de6b4,0x103e10b4],0x80:[0x103de684,0x103e10b8]}
    for offset,expected in fields.items():
        found=[]
        for pc in range(0x103de644,0x103e278c,4):
            w=word(pc)
            if w&0x0e500000==0x04100000 and w&4095==offset and (w>>16)&15 not in (13,15):
                found.append(pc)
        require(found==expected,'metrics base-field inventory changed')
    metrics=[]
    for pc,size,signed,expression in [(0x103e11e8,2,False,'r0 + r1'),
            (0x103e1208,4,False,'fp + r1'),(0x103e123c,4,False,'sb + 4'),
            (0x103e1268,1,True,'r7 + 1'),(0x103e127c,1,False,'r7, only when NE')]:
        metrics.append(dict(ins(pc),bytes=size,signed=signed,address_expression=expression))
    globals_={x:dict(address=x,literal_words=[],ARM_literal_loads=[]) for x in
        (0x1149a7c8,0x1149a8f0,0x11458c24,0x11497bf4)}
    branches={x:[] for x in (0x103ffa14,0x103ffa40,0x103dfd78,0x103df0f0)}
    words=array.array('I');words.frombytes(raw)
    for i,w in enumerate(words):
        pc=BASE+4*i
        if w in globals_:globals_[w]['literal_words'].append(pc)
        if FONT_START<=pc<FONT_END:continue
        if w&0x0f7f0000==0x051f0000:
            address=pc+8+((w&4095) if w&0x800000 else -(w&4095))
            if BASE<=address<BASE+len(raw)-3 and address%4==0 and word(address) in globals_:
                globals_[word(address)]['ARM_literal_loads'].append(dict(ins(pc),literal=address,
                    next_instructions=[ins(x) for x in range(pc+4,pc+20,4)]))
        if w&0x0e000000==0x0a000000:
            offset=(w&0xffffff)<<2
            if offset&0x2000000:offset-=0x4000000
            target=pc+8+offset
            if target in branches:branches[target].append(ins(pc))
    regions=[]
    for name,start,end in [
            ('Display obtain',0x103ffa14,0x103ffa40),('Display release',0x103ffa40,0x103ffa74),
            ('save port, release, sleep, acquire, restore port',0x103ffa74,0x103ffae0),
            ('second save/release/sleep/restore helper',0x103ffaec,0x103ffb54),
            ('port copy save and unconditional SetPort restore',0x10a6103c,0x10a61080),
            ('native task sleep and suspend',0x1042a28c,0x1042a2d4),
            ('UI obtain and context entry',0x1002b848,0x1002b8b4),
            ('UI context exit and release tail',0x1002b800,0x1002b848),
            ('native SetFont bitmap/stroke dispatch',0x103dfe98,0x103dfef4),
            ('Unicode width delegates to original Unicode dispatcher',0x103dfae0,0x103dfb50),
            ('bitmap metric bound and index arithmetic',0x103e11c0,0x103e1290),
            ('native mono blit source/destination publication',0x10432390,0x10432420),
            ('native default bitmap bank callbacks',0x1042f56c,0x1042f590)]:
        regions.append(dict(name=name,start=start,end=end,
            sha256=hashlib.sha256(raw[start-BASE:end-BASE]).hexdigest(),
            instructions=[ins(x) for x in range(start,end,4)]))
    current=live(0x1149321c);source=current+live(current+0x8c);destination=live(0x11493190)
    bitmaps=[]
    for role,address in [('current font bitmap',source),('current port bitmap',destination)]:
        bitmaps.append(dict(role=role,address=address,callbacks={hex(o):live(address+o) for o in
            (0xc8,0xcc,0xd4,0xd8,0xdc,0xe0,0xe4,0xe8,0xec,0xf0,0xf4,0xf8,0xfc,0x100,0x104)}))
    semaphore=0x11458c24;data=ram[semaphore-BASE:semaphore-BASE+40]
    require(struct.unpack_from('<I',data,12)[0]==0x53454d41,'Display native semaphore')
    current_task_slot=word(0x1042bd48)
    report=dict(schema='si34-font-graphics-lifetime-obligations/1',raw=pin(a.raw),snapshot=pin(a.snapshot),tool=pin(__file__),
        metric_base_field_loads={hex(k):[ins(x) for x in v] for k,v in fields.items()},
        bitmap_metric_scalar_loads=metrics,metrics_character_bound_fields=['font+0x4e first','font+0x4c last'],
        metrics_index='zero-extended 16-bit (character-first) multiplied by four',
        builtin_flags_at_0x56=sorted(set(struct.unpack_from('<H',raw,f['address']-BASE+0x56)[0] for f in fonts)),
        stroke_path_preserved_for_external_fonts=True,
        current_bitmap_callback_snapshot=bitmaps,global_reference_candidates=list(globals_.values()),
        direct_branch_candidates={hex(k):v for k,v in branches.items()},pinned_regions=regions,
        Display_semaphore=dict(address=semaphore,name=data[16:24].split(b'\0')[0].decode(),
            count=live(semaphore+24),waiters=live(semaphore+32),queue=live(semaphore+36),
            initialized_gate=0x11497bf4,initialized_gate_value=live(0x11497bf4),
            recursive_owner_not_present_in_this_semaphore_structure=True),
        current_task=dict(native_accessor=0x1042c170,literal=0x1042bd48,slot=current_task_slot,
            captured_value=live(current_task_slot)),
        established_edges=[
            '103ffa14 -> native semaphore obtain 103a7aac with suspend=-1, after the initialization gate.',
            '103ffa40 -> native release 103a7964 only while semaphore count is zero.',
            '103ffa74 and103ffaec save port/graphics state, release Display, call1042a28c(1), reacquire and restore SetPort if changed.',
            'Both helpers also always call10a61058: copy the saved0xfc bytes back into the current port and tail-call SetPort, even when the port address did not change.',
            '104323a8 loads SOURCE bitmap from blit record+18;104323b4 publishes it to global1149a8f0.',
            '104323ec loads DESTINATION bitmap from blit record+1c;104323f4 publishes it to global1149a7c8.',
            'The global survives normal callback return; its continued dataflow is an explicit obligation.',
            'Accepted font and destination bank callbacks+c8/+cc/+d4 point to simple original stubs1042f56c/1042f584/1042f588.',
            'Every original built-in font has flags8, so SetFont selects bitmap, not the stroke-bit2 branch.'],
        open_obligations=[
            'Whole-image constructed aliases of retained blit-source global and asynchronous source consumers.',
            'Display owner identity across native yield, all tasks, IRQ/HISR and acquisition failure.',
            'Nonlocal unwinds skipping a cache-context return; native task deletion and stack changes.',
            'Context switching must restore every suspended parent source before it resumes.',
            'Default callback snapshots do not prove every future custom port callback or device type.'],
        scheduler_or_exception_closure_proven=False,whole_OS_indirect_closure_proven=False,
        runtime_modified=False,native_allocator_reclaimed_bytes=0)
    a.output.parent.mkdir(parents=True,exist_ok=True)
    with a.output.open('x') as f:f.write(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(metric_scalar_loads=len(metrics),source_global_literal_words=len(globals_[0x1149a8f0]['literal_words']),
        Display_native_semaphore=True,native_allocator_reclaimed_bytes=0)))


if __name__=='__main__':main()
