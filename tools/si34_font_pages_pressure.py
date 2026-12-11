#!/usr/bin/env python3
"""Compare actual native malloc fragmentation with independent font-page pools.

Only copied endpoint RAM and original allocator machine code execute. No font
consumers run here: this verifies allocation policy, not release permission.
"""
import argparse
import io
import json
from pathlib import Path
import struct

from si34_memory_fontbanks import BASE,pin,require
from si34_memory_font_render import ENDPOINT_SHA
from si34_font_page_codec import make_plan
from si34_memory_pressure import pool_list
from verify_si2_runtime_state import Snapshot,POOL_COUNT,POOL_HEAD

MODULE=0x116c6000
STACK,STOP=0x24000000,0x25000000
MALLOC,FREE=0x10421120,0x104210e8


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    for name in ('raw','snapshot','build','output'):ap.add_argument('--'+name,type=Path,required=True)
    ap.add_argument('--lazy-startup',action='store_true')
    a=ap.parse_args();raw=a.raw.read_bytes()
    require(pin(a.snapshot)['sha256']==ENDPOINT_SHA,'accepted snapshot')
    import unicorn as un
    from unicorn import arm_const as ar
    from elftools.elf.elffile import ELFFile
    plan,writes=make_plan(raw);module=(a.build/'pages.bin').read_bytes()
    require(plan==json.loads((a.build/'PLAN.json').read_text()),'exact page plan')
    elf=ELFFile(io.BytesIO((a.build/'pages.elf').read_bytes()))
    symbols={s.name:s['st_value'] for s in elf.get_section_by_name('.symtab').iter_symbols() if s.name}
    snap=Snapshot(a.snapshot,dict(nand=4232,arm=204,cpu_events=4))
    ram=b''.join(snap.physical(BASE+i,65536) for i in range(0,32<<20,65536));snap.finish()
    registers=[getattr(ar,'UC_ARM_REG_R'+str(i)) for i in range(13)];invalid=[]
    def machine(candidate):
        m=un.Uc(un.UC_ARCH_ARM,un.UC_MODE_ARM);m.ctl_set_cpu_model(ar.UC_CPU_ARM_926)
        m.mem_map(BASE,len(ram));m.mem_write(BASE,ram)
        m.mem_map(STACK,65536);m.mem_map(STOP,4096)
        if candidate:
            m.mem_write(MODULE,module)
            for address,data in writes:m.mem_write(address,data)
            m.mem_write(plan['controls_address'],bytes(plan['controls_bytes']+plan['cache_bytes']))
        def bad(u,access,address,size,value,ignored):
            invalid.append(dict(pc=u.reg_read(ar.UC_ARM_REG_PC),address=address,size=size));return False
        m.hook_add(un.UC_HOOK_MEM_INVALID,bad);return m
    def call(m,address,*args):
        sp=STACK+0xff00;m.reg_write(ar.UC_ARM_REG_CPSR,0x13)
        m.reg_write(ar.UC_ARM_REG_SP,sp);m.reg_write(ar.UC_ARM_REG_LR,STOP)
        for r,v in zip(registers[4:12],range(0xabc00004,0xabc0000c)):m.reg_write(r,v)
        for i,value in enumerate(args):
            if i<4:m.reg_write(registers[i],value)
            else:m.mem_write(sp+4*(i-4),struct.pack('<I',value))
        m.emu_start(address,STOP,count=30000000,timeout=10000000)
        require(m.reg_read(ar.UC_ARM_REG_PC)==STOP and m.reg_read(ar.UC_ARM_REG_SP)==sp,'native return')
        require([m.reg_read(r) for r in registers[4:12]]==list(range(0xabc00004,0xabc0000c)),'native AAPCS')
        require(m.reg_read(ar.UC_ARM_REG_CPSR)&0xff==0x13,'native IRQ/mode')
        return m.reg_read(registers[0])
    word=lambda m,a:struct.unpack('<I',m.mem_read(a,4))[0]
    class View:
        def __init__(self,m):self.m=m
        def physical(self,address,count):return bytes(self.m.mem_read(address,count))
    def pools(m):
        count=word(m,POOL_COUNT);head=word(m,POOL_HEAD);address=head;seen=set();out=[]
        require(0<count<=81,'pool count bound')
        for _ in range(count):
            require(address not in seen,'pool cycle');seen.add(address)
            data=bytes(m.mem_read(address,68));w=struct.unpack('<17I',data)
            require(w[5]==0x44594e41,'native DYNA')
            d=dict(address=hex(address),previous=hex(w[0]),next=hex(w[1]),name=data[24:32].split(b'\0')[0].decode(),
                start=hex(w[8]),bytes=w[9],raw_hex=data.hex())
            out.append(pool_list(View(m),d));address=w[1]
        require(address==head and all(p['free_list_consistent'] for p in out),'native linked free blocks')
        return out
    def inventory(rows):
        # Native free reinserts coalesced blocks in a different circular-list
        # order. pools() validates all links; ownership equality compares extents.
        return {p['descriptor']['name']:dict(free=p['validated_total_free_payload'],
            largest=p['validated_largest_free_payload'],nodes=sorted([
                {k:n[k] for k in ('address','end','status','payload_bytes')} for n in p['nodes']],
                key=lambda n:n['address'])) for p in rows}
    results=[]
    for candidate in (False,True):
        m=machine(candidate)
        startup=[]
        if candidate:
            if not a.lazy_startup:require(call(m,symbols['pnv_create'])==0,'actual native pool registration')
            else:require(json.loads((a.build/'MODULE.json').read_text())['pool_registration_enabled'],'lazy enabled module')
            pc=0x10421160;before=word(m,pc)
            offset=symbols['pnv_malloc' if a.lazy_startup else 'pnv_allocate']-pc-8
            expected=0xeb000000|(((0x103a9404-pc-8)>>2)&0xffffff)
            require(before==expected and offset%4==0,'malloc exact dynamic-call pin')
            m.mem_write(pc,struct.pack('<I',0xeb000000|((offset>>2)&0xffffff)))
            if a.lazy_startup:
                require(word(m,POOL_COUNT)==7,'no pools before native first malloc')
                # Raw boot starts with SYSMEM as the default. Even a working
                # early SYS malloc must not initialize our pools before PSMEM.
                default=word(m,0x11330390)
                m.mem_write(0x11330390,struct.pack('<I',0x114825f0))
                p=call(m,MALLOC,24576)
                require(p and word(m,POOL_COUNT)==7 and not word(m,symbols['pnv_stats']+32),
                    'early SYSMEM allocation must not initialize pools')
                call(m,FREE,p);m.mem_write(0x11330390,struct.pack('<I',default))
                startup.append(dict(stage='early SYSMEM default',pool_count=7,init_state=0,request_succeeded=True))
                # A request observing another initializer does not wait, recurse
                # or claim partially initialized pools. It uses the original pool.
                m.mem_write(symbols['pnv_stats']+32,struct.pack('<I',1))
                p=call(m,MALLOC,24576);require(p and word(m,POOL_COUNT)==7,'concurrent initialization bypass')
                call(m,FREE,p);m.mem_write(symbols['pnv_stats']+32,bytes(4))
                startup.append(dict(stage='initializer in progress',pool_count=7,request_succeeded=True))
                p=call(m,MALLOC,65536);require(p and word(m,POOL_COUNT)==81,'first native malloc creates pools')
                call(m,FREE,p)
                require(word(m,symbols['pnv_stats']+32)==2,'successful ready publication')
                startup.append(dict(stage='first native malloc',pool_count=81,init_state=2))
                p=call(m,MALLOC,65536);require(p and word(m,POOL_COUNT)==81,'no duplicate registration')
                call(m,FREE,p)
        before=pools(m);held=[];owners={};stages=[]
        # Existing fixed partitions are still called first by original malloc.
        small=[]
        for size in (1,4,8,16,32,64,128,256,512):
            p=call(m,MALLOC,size);require(p,'ordinary small malloc');small.append(p)
        for p in reversed(small):call(m,FREE,p)
        require(inventory(pools(m))==inventory(before),'small allocations coalesce')
        for index in range(80):
            size=24*1024;p=call(m,MALLOC,size)
            if not p:break
            owner=word(m,p-4);owners[hex(owner)]=owners.get(hex(owner),0)+1
            data=bytes([(index*31+3)&255])*size;m.mem_write(p,data);held.append((p,data))
        stages.append(dict(stage='80 medium requests',succeeded=len(held),pools=inventory(pools(m))))
        require(len(held)==80,'both sides accept identical pressure workload')
        live=[]
        for i,(p,data) in enumerate(held):
            if i%2:call(m,FREE,p)
            else:live.append((p,data))
        stages.append(dict(stage='alternate frees',pools=inventory(pools(m))))
        large=call(m,MALLOC,512*1024)
        stages.append(dict(stage='512KiB request',pointer=large,pools=inventory(pools(m))))
        if large:m.mem_write(large,bytes([0x69])*(512*1024))
        for p,data in live:require(m.mem_read(p,len(data))==data,'held medium allocation intact')
        for p,_ in reversed(live):call(m,FREE,p)
        if large:
            require(m.mem_read(large,512*1024)==bytes([0x69])*(512*1024),'held large intact');call(m,FREE,large)
        restored=pools(m)
        if inventory(restored)!=inventory(before):
            failure=dict(candidate=candidate,before=inventory(before),after=inventory(restored),stages=stages)
            a.output.with_name(a.output.stem+'-FAILED.json').write_text(json.dumps(failure,indent=2)+'\n')
            raise ValueError('all ownership/free maxima coalesced')
        results.append(dict(candidate=candidate,startup=startup,before=inventory(before),stages=stages,
            allocation_owners=owners,large_512KiB_succeeded=bool(large),all_held_data_intact=True,
            all_pools_restored=True,stats=list(struct.unpack('<32I',m.mem_read(symbols['pnv_stats'],128))) if candidate else None))
    require(not invalid,'no invalid memory accesses')
    report=dict(schema='si34-font-page-native-malloc-fragmentation/1',raw=pin(a.raw),snapshot=pin(a.snapshot),
        build=pin(a.build/'pages.bin'),tool=pin(__file__),cases=results,
        original_malloc_and_free_bodies_execute=True,only_dynamic_malloc_call_replaced=True,
        policy='smallest supplemental pool first for <=64KiB; larger requests use original pool then no-memory overflow',
        native_allocator_reclaimed_bytes=0,full_boot_or_font_consumer_closure_proven=False,invalid=invalid)
    a.output.parent.mkdir(parents=True,exist_ok=True)
    with a.output.open('x') as f:f.write(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(baseline_512KiB=results[0]['large_512KiB_succeeded'],
        candidate_512KiB=results[1]['large_512KiB_succeeded'],all_pools_restored=True)))


if __name__=='__main__':main()
