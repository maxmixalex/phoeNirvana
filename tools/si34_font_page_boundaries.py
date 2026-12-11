#!/usr/bin/env python3
"""Measure bounded ARM page reads and preserve exact native scalar-load ABI.

Instruction counts include explicit within-block CPSR-control edge corrections.
They are not cycles or a hardware timing claim. Scheduler behavior still needs
the model; previous uncorrected block-entry counts remain historical evidence.
"""
import argparse
import io
import json
from pathlib import Path
import struct

from si34_memory_fontbanks import BASE,font_records,pin,require
from si34_memory_font_render import ENDPOINT_SHA
from si34_font_page_codec import make_plan
from si34_font_pages_component import wrappers,MONO_SOURCE,DIRECT_FONT
from verify_si2_runtime_state import Snapshot

MODULE,STACK,STOP=0x116c6000,0x24000000,0x25000000


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    for name in ('raw','snapshot','build','output'):ap.add_argument('--'+name,type=Path,required=True)
    a=ap.parse_args();raw=a.raw.read_bytes();fonts=font_records(raw);plan,writes=make_plan(raw)
    require(pin(a.snapshot)['sha256']==ENDPOINT_SHA,'accepted endpoint')
    import unicorn as un
    from unicorn import arm_const as ar
    from elftools.elf.elffile import ELFFile
    elf=ELFFile(io.BytesIO((a.build/'pages.elf').read_bytes()))
    symbols={s.name:s['st_value'] for s in elf.get_section_by_name('.symtab').iter_symbols() if s.name}
    snap=Snapshot(a.snapshot,dict(nand=4232,arm=204,cpu_events=4))
    ram=b''.join(snap.physical(BASE+i,65536) for i in range(0,32<<20,65536));snap.finish()
    candidate_ram=bytearray(ram);candidate_ram[MODULE-BASE:MODULE-BASE+16384]=(a.build/'pages.bin').read_bytes()
    for address,data in writes:candidate_ram[address-BASE:address-BASE+len(data)]=data
    candidate_ram[plan['controls_address']-BASE:plan['controls_address']-BASE+plan['controls_bytes']+plan['cache_bytes']]=bytes(plan['controls_bytes']+plan['cache_bytes'])
    _,hooks=wrappers(raw)
    for h in hooks:
        offset=symbols[h['symbol']]-h['address']-8
        struct.pack_into('<I',candidate_ram,h['address']-BASE,(h['before']&0xf0000000)|0x0a000000|((offset>>2)&0xffffff))
    regs=[getattr(ar,'UC_ARM_REG_R'+str(i)) for i in range(13)]
    invalid=[]
    def machine(data):
        m=un.Uc(un.UC_ARCH_ARM,un.UC_MODE_ARM);m.ctl_set_cpu_model(ar.UC_CPU_ARM_926)
        m.mem_map(BASE,len(data));m.mem_write(BASE,bytes(data));m.mem_map(STACK,65536);m.mem_map(STOP,4096)
        def bad(u,access,address,size,value,ignored):
            invalid.append(dict(pc=u.reg_read(ar.UC_ARM_REG_PC),address=address,size=size));return False
        m.hook_add(un.UC_HOOK_MEM_INVALID,bad);return m
    m=machine(candidate_ram);meter={'critical':0,'outside':[],'block':None,'edge_adjustments':0}
    def blocks(u,address,size,ignored):
        meter['block']=(address,size)
        if u.reg_read(ar.UC_ARM_REG_CPSR)&0xc0==0xc0:
            meter['critical']+=size//4
            if not MODULE<=address<MODULE+16384:meter['outside'].append(address)
    watch=m.hook_add(un.UC_HOOK_BLOCK,blocks)
    # A block hook alone sees only its entry CPSR. Correct the rest of the
    # current block whenever an executed native MSR changes IRQ/FIQ control.
    controls=[]
    for offset in range(0,16384,4):
        w=struct.unpack_from('<I',candidate_ram,MODULE-BASE+offset)[0]
        if w&0xfffffff0==0xe121f000:controls.append((MODULE+offset,w&15))
    require(controls and all(r<13 for _,r in controls),'register CPSR-control writes in bounded module')
    def control_edge(u,address,size,register):
        block_start,block_bytes=meter['block']
        require(block_start<=address<block_start+block_bytes,'MSR within current translated block')
        before=(u.reg_read(ar.UC_ARM_REG_CPSR)&0xc0)==0xc0
        after=(u.reg_read(regs[register])&0xc0)==0xc0
        adjustment=((block_start+block_bytes-address-4)//4)*(int(after)-int(before))
        meter['critical']+=adjustment;meter['edge_adjustments']+=adjustment
    control_watches=[m.hook_add(un.UC_HOOK_CODE,control_edge,user_data=r,begin=p,end=p+3) for p,r in controls]
    def call(address,*args,cpsr=0x13):
        sp=STACK+0xff00;m.reg_write(ar.UC_ARM_REG_CPSR,cpsr)
        m.reg_write(ar.UC_ARM_REG_SP,sp);m.reg_write(ar.UC_ARM_REG_LR,STOP)
        for i,value in enumerate(args):m.reg_write(regs[i],value)
        meter['critical']=0;meter['edge_adjustments']=0
        m.emu_start(address,STOP,count=1000000,timeout=5000000)
        require(m.reg_read(ar.UC_ARM_REG_PC)==STOP and m.reg_read(ar.UC_ARM_REG_SP)==sp,'reader return')
        require(m.reg_read(ar.UC_ARM_REG_CPSR)&0xff==cpsr&0xff,'reader restores exact interrupt/mode bits')
        return m.reg_read(regs[0]),meter['critical']
    pages=[]
    for block in plan['blocks']:
        m.mem_write(symbols['pnv_tags'],bytes(128))
        address=block['address'];value,count=call(symbols['pnv_read'],address,1,0)
        require(value==raw[address-BASE],'original page byte')
        pages.append(dict(page=address,encoded_bytes=block['encoded_bytes'],critical_block_instructions=count,
            within_block_MSR_edge_adjustment=meter['edge_adjustments']))
    crossing=[]
    for block in plan['blocks']:
        address=block['address']+4095
        m.mem_write(symbols['pnv_tags'],bytes(128))
        value,count=call(symbols['pnv_read'],address,4,0)
        require(value==int.from_bytes(ram[address-BASE:address-BASE+4],'little'),'cross-page exact original bytes')
        crossing.append(count)
    masks=[]
    for cpsr in (0x13,0x53,0x93,0xd3):
        value,count=call(symbols['pnv_read'],plan['blocks'][0]['address'],4,0,cpsr=cpsr)
        masks.append(dict(initial=cpsr,final=m.reg_read(ar.UC_ARM_REG_CPSR)&255))
    require(not meter['outside'],'critical section calls outside module')
    m.hook_del(watch)
    for watch in control_watches:m.hook_del(watch)
    # Fresh isolated instruction CPUs retain exact native register semantics.
    # Word/halfword sites use their actual built-in table alignment. External
    # source bypass also executes native-width loads inside the reader.
    require(all((f['address']+struct.unpack_from('<I',raw,f['address']-BASE+o)[0])%4==0
        for f in fonts for o in (0x7c,0x80)),'native builtin metric alignment')
    originals=machine(ram);candidate=machine(candidate_ram)
    bitmap=plan['builtin_bitmaps'][1];font=fonts[1]['address']
    for u in (originals,candidate):
        u.mem_write(0x1149a8f0,struct.pack('<I',bitmap));u.mem_write(0x1149321c,struct.pack('<I',font))
    instruction_cases=[]
    for h in hooks:
        pc=h['address'];w=h['before'];rn=(w>>16)&15;rd=(w>>12)&15
        if w&0x0c000000==0x04000000:reg=bool(w&0x2000000);off=w&4095
        else:reg=not bool(w&0x400000);off=(w&15) if reg else ((w>>4)&0xf0)|(w&15)
        samples=[plan['blocks'][i]['address']+off_ for i in (0,1,len(plan['blocks'])//2,len(plan['blocks'])-1)
            for off_ in (0,4,4092)]
        for address in samples:
            for flags in (0,0xf0000000):
                values=[0xabc00000+i for i in range(13)]
                values[3]=font
                if reg:
                    values[off]=0;values[rn]=address
                else:values[rn]=address-off if w&0x800000 else address+off
                # r3 is a byte-loop index for style loads, but actual font for metrics.
                if pc in DIRECT_FONT[:5]:values[3]=font
                observed=[]
                for u in (originals,candidate):
                    for r,v in zip(regs,values):u.reg_write(r,v)
                    u.reg_write(ar.UC_ARM_REG_SP,STACK+0xfe00);u.reg_write(ar.UC_ARM_REG_LR,0xabc0000e)
                    u.reg_write(ar.UC_ARM_REG_CPSR,flags|0x13)
                    u.emu_start(pc,pc+4,count=1000000,timeout=5000000)
                    require(u.reg_read(ar.UC_ARM_REG_PC)==pc+4,'one original-load continuation')
                    observed.append([u.reg_read(r) for r in regs]+[u.reg_read(ar.UC_ARM_REG_SP),
                        u.reg_read(ar.UC_ARM_REG_LR),u.reg_read(ar.UC_ARM_REG_CPSR)])
                require(observed[0]==observed[1],'load ABI/flags '+hex(pc)+' '+hex(address))
                instruction_cases.append(dict(pc=pc,address=address,flags=hex(flags),bytes=h['bytes']))
    require(not invalid,'no invalid native addresses')
    report=dict(schema='si34-font-independent-pages-native-boundaries/1',raw=pin(a.raw),snapshot=pin(a.snapshot),
        module=pin(a.build/'pages.bin'),tool=pin(__file__),page_miss_measurements=pages,
        maximum_one_page_critical_block_instructions=max(x['critical_block_instructions'] for x in pages),
        cross_page_cases=len(crossing),maximum_cross_page_critical_block_instructions=max(crossing),
        interrupt_masks=masks,critical_section_external_basic_blocks=meter['outside'],
        exact_native_load_register_flag_cases=instruction_cases,invalid=invalid,
        published_decoded_pointers=False,caller_pin_or_ownership_token=False,
        instruction_block_counts_are_not_cycles=True,actual_scheduler_or_hardware_timing_proven=False,
        within_block_CPSR_control_edges_corrected=True,control_write_sites=[p for p,_ in controls],
        native_allocator_reclaimed_bytes=0)
    a.output.parent.mkdir(parents=True,exist_ok=True)
    with a.output.open('x') as f:f.write(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(pages=len(pages),maximum_page_instructions=report['maximum_one_page_critical_block_instructions'],
        maximum_cross_page_instructions=max(crossing),load_cases=len(instruction_cases),native_allocator_reclaimed_bytes=0)))


if __name__=='__main__':main()
