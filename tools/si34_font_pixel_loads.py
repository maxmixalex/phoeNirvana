#!/usr/bin/env python3
"""Discover native bitmap-read instructions for subsequent static closure.

This read observation is a seed, never a trace-only deletion or reclaim proof.
Original font bytes, native code and all allocator ownership remain unchanged.
"""
import argparse
import bisect
import collections
import hashlib
import json
from pathlib import Path
import struct

from si34_memory_fontbanks import BASE,FONT_START,FONT_END,font_records,pin,require
from si34_memory_font_render import ENDPOINT_SHA,SETFONT,WIDTH,DRAW
from verify_si2_runtime_state import Snapshot


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    for name in ('raw','snapshot','output'):ap.add_argument('--'+name,type=Path,required=True)
    a=ap.parse_args();raw=a.raw.read_bytes();fonts=font_records(raw)
    require(pin(a.snapshot)['sha256']==ENDPOINT_SHA,'accepted endpoint')
    import unicorn as un
    from unicorn import arm_const as ar
    from capstone import Cs,CS_ARCH_ARM,CS_MODE_ARM
    snap=Snapshot(a.snapshot,dict(nand=4232,arm=204,cpu_events=4))
    ram=b''.join(snap.physical(BASE+i,65536) for i in range(0,32<<20,65536));snap.finish()
    m=un.Uc(un.UC_ARCH_ARM,un.UC_MODE_ARM);m.ctl_set_cpu_model(ar.UC_CPU_ARM_926)
    m.mem_map(BASE,len(ram));m.mem_write(BASE,ram)
    STACK,STOP,TEXT=0x24000000,0x25000000,0x26000000
    for address,size in ((STACK,65536),(STOP,4096),(TEXT,4096)):m.mem_map(address,size)
    regs=[getattr(ar,'UC_ARM_REG_R'+str(i)) for i in range(13)]
    starts=[f['address']+f['metadata_bytes'] for f in fonts]
    ends=[f['address']+f['bytes'] for f in fonts]
    reads={};invalid=[];context={}
    def observe(machine,access,address,size,value,ignored):
        index=bisect.bisect_right(starts,address)-1
        if index<0 or address>=ends[index]:return
        pc=machine.reg_read(ar.UC_ARM_REG_PC)
        if pc not in reads:
            reads[pc]=dict(address=pc,instruction=struct.unpack_from('<I',raw,pc-BASE)[0],
                sizes=collections.Counter(),fonts=set(),contexts=set(),count=0,
                first_read=dict(address=address,size=size,font=fonts[index]['name'],
                    registers=[machine.reg_read(r) for r in regs],CPSR=machine.reg_read(ar.UC_ARM_REG_CPSR)))
        entry=reads[pc];entry['sizes'][size]+=1;entry['fonts'].add(fonts[index]['name'])
        entry['contexts'].add((context['font'],context['face']));entry['count']+=1
    def bad(machine,access,address,size,value,ignored):
        invalid.append(dict(pc=machine.reg_read(ar.UC_ARM_REG_PC),address=address,size=size));return False
    m.hook_add(un.UC_HOOK_MEM_READ,observe,begin=FONT_START,end=FONT_END-1)
    m.hook_add(un.UC_HOOK_MEM_INVALID,bad)
    def word(address):return struct.unpack('<I',m.mem_read(address,4))[0]
    def call(address,*args):
        sp=STACK+0xff00;m.reg_write(ar.UC_ARM_REG_CPSR,0x13)
        m.reg_write(ar.UC_ARM_REG_SP,sp);m.reg_write(ar.UC_ARM_REG_LR,STOP)
        for r,v in zip(regs[4:12],range(0xaca00004,0xaca0000c)):m.reg_write(r,v)
        for i,value in enumerate(args):m.reg_write(regs[i],value)
        m.emu_start(address,STOP,count=30000000,timeout=10000000)
        require(m.reg_read(ar.UC_ARM_REG_PC)==STOP and m.reg_read(ar.UC_ARM_REG_SP)==sp,'native call return')
        return m.reg_read(ar.UC_ARM_REG_R0)
    cases=[]
    for font in fonts:
        # Ordinary style, then each native txFace flag independently. These are
        # branch-discovery fixtures, not a promise that every bit is a UI option.
        for face in (0,1,2,4,8,16,32,64,128):
            context.update(font=font['name'],face=face)
            call(SETFONT,font['address']);call(0x103daf14,word(0x1149381c))
            for port in (0x11493190,word(0x1149381c)):
                m.mem_write(port+0x90,struct.pack('<H',face))
            call(0x103d2ae0,10,30)
            values=[ord(c) for c in 'A1π∑√−中文']
            for bank in range(font['bank_count']):
                ranges=[r for r in font['unicode_ranges'] if r['bank']==bank and r['last']>0]
                values.append(max(1,ranges[0]['first']))
            m.mem_write(TEXT,struct.pack('<'+'H'*(len(values)+1),*values,0))
            width=call(WIDTH,TEXT,0,len(values),1);draw=call(DRAW,TEXT,0,len(values),0)
            cases.append(dict(font=font['name'],face=face,width=width,draw=draw))
    md=Cs(CS_ARCH_ARM,CS_MODE_ARM)
    for row in reads.values():
        instruction=next(md.disasm(struct.pack('<I',row['instruction']),row['address']))
        row.update(mnemonic=instruction.mnemonic,operands=instruction.op_str,
            sizes=dict(row['sizes']),fonts=sorted(row['fonts']),contexts=sorted(row['contexts']))
    require(not invalid,'invalid native access')
    report=dict(schema='si34-native-font-pixel-load-discovery/1',raw=pin(a.raw),snapshot=pin(a.snapshot),
        tool=pin(__file__),observed_read_instructions=sorted(reads.values(),key=lambda r:r['address']),
        cases=cases,invalid=invalid,original_font_and_native_code_unchanged=True,
        no_pool_registration=True,read_observation_is_only_a_static_analysis_seed=True,
        complete_consumer_closure=False,native_allocator_reclaimed_bytes=0)
    a.output.parent.mkdir(parents=True,exist_ok=True)
    with a.output.open('x') as f:f.write(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(cases=len(cases),read_instructions=len(reads),
        sites=[hex(x) for x in sorted(reads)],native_allocator_reclaimed_bytes=0)))


if __name__=='__main__':main()
