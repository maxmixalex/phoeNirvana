#!/usr/bin/env python3
"""Independently count every ARM instruction for selected masked page misses."""
import argparse
import io
import json
from pathlib import Path
import struct

from si34_memory_fontbanks import BASE,pin,require
from si34_font_page_codec import make_plan
from verify_si2_runtime_state import Snapshot


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    for n in ('boundaries','build','output'):ap.add_argument('--'+n,type=Path,required=True)
    a=ap.parse_args();report=json.loads(a.boundaries.read_text())
    raw_path=Path(report['raw']['path']);snapshot_path=Path(report['snapshot']['path'])
    require(pin(raw_path)==report['raw'] and pin(snapshot_path)==report['snapshot'],'input bindings')
    raw=raw_path.read_bytes();plan,writes=make_plan(raw)
    require(pin(a.build/'pages.bin')==report['module'],'module binding')
    import unicorn as un
    from unicorn import arm_const as ar
    from elftools.elf.elffile import ELFFile
    elf=ELFFile(io.BytesIO((a.build/'pages.elf').read_bytes()))
    syms={s.name:s['st_value'] for s in elf.get_section_by_name('.symtab').iter_symbols() if s.name}
    snap=Snapshot(snapshot_path,dict(nand=4232,arm=204,cpu_events=4))
    ram=b''.join(snap.physical(BASE+i,65536) for i in range(0,32<<20,65536));snap.finish()
    m=un.Uc(un.UC_ARCH_ARM,un.UC_MODE_ARM);m.ctl_set_cpu_model(ar.UC_CPU_ARM_926)
    m.mem_map(BASE,len(ram));m.mem_write(BASE,ram)
    m.mem_map(0x24000000,65536);m.mem_map(0x25000000,4096)
    m.mem_write(0x116c6000,(a.build/'pages.bin').read_bytes())
    for p,data in writes:m.mem_write(p,data)
    m.mem_write(plan['controls_address'],bytes(plan['controls_bytes']+plan['cache_bytes']))
    counter={'n':0,'outside':[]}
    def instruction(u,p,size,ignored):
        if u.reg_read(ar.UC_ARM_REG_CPSR)&0xc0==0xc0:
            counter['n']+=1
            if not 0x116c6000<=p<0x116ca000:counter['outside'].append(p)
    m.hook_add(un.UC_HOOK_CODE,instruction)
    entries=report['page_miss_measurements']
    selected=[entries[0],max(entries,key=lambda e:e['critical_block_instructions'])]
    outcomes=[]
    for case in selected:
        m.mem_write(syms['pnv_tags'],bytes(128));counter['n']=0
        m.reg_write(ar.UC_ARM_REG_CPSR,0x13);m.reg_write(ar.UC_ARM_REG_SP,0x2400ff00)
        m.reg_write(ar.UC_ARM_REG_LR,0x25000000)
        for reg,value in ((ar.UC_ARM_REG_R0,case['page']),(ar.UC_ARM_REG_R1,1),(ar.UC_ARM_REG_R2,0)):
            m.reg_write(reg,value)
        m.emu_start(syms['pnv_read'],0x25000000,count=1000000)
        require(m.reg_read(ar.UC_ARM_REG_PC)==0x25000000 and m.reg_read(ar.UC_ARM_REG_CPSR)&255==0x13,
            'native reader return and control')
        require(m.reg_read(ar.UC_ARM_REG_R0)==raw[case['page']-BASE],'original byte')
        require(counter['n']==case['critical_block_instructions'] and not counter['outside'],
            'per-instruction masked count differs from corrected block count')
        outcomes.append(dict(page=case['page'],every_instruction_count=counter['n'],
            corrected_block_count=case['critical_block_instructions']))
    result=dict(schema='si34-font-masked-instruction-crosscheck/1',boundaries=pin(a.boundaries),
        module=report['module'],raw=report['raw'],snapshot=report['snapshot'],tool=pin(__file__),
        cases=outcomes,every_executed_instruction_observed=True,instruction_counts_are_not_cycles=True,
        native_allocator_reclaimed_bytes=0)
    with a.output.open('x') as f:f.write(json.dumps(result,indent=2)+'\n')
    print(json.dumps(outcomes))


if __name__=='__main__':main()
