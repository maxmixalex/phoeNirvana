#!/usr/bin/env python3
"""Actual relocated archive/restore dialog ARM; SDK and move result boundaries.

This is a compiled ABI test. It does not execute an original filesystem or
qualify the move; the real C file-boundary tests cover that separately.
"""
import argparse
import json
from pathlib import Path
import struct
import sys
from elftools.elf.elffile import ELFFile
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_ARM,UC_HOOK_CODE
from unicorn.arm_const import UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3,UC_ARM_REG_R4,UC_ARM_REG_R5,UC_ARM_REG_R6,UC_ARM_REG_R7,UC_ARM_REG_R8,UC_ARM_REG_R9,UC_ARM_REG_R10,UC_ARM_REG_R11,UC_ARM_REG_LR,UC_ARM_REG_PC,UC_ARM_REG_SP,UC_ARM_REG_CPSR
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'host'))
from phoeplatform.storage import pin,checked


def verify(path):
    build=json.loads(path.read_text())
    for row in build['sources']+[build['header']]:checked(row)
    cases=[]
    for mode in ('archive','restore'):
        artifact=build['artifacts'][mode]
        with checked(artifact['elf']).open('rb') as file:
            elf=ELFFile(file);symbols={s.name:s['st_value'] for s in elf.get_section_by_name('.symtab').iter_symbols()}
        blob=checked(artifact['artifact']).read_bytes();assert blob[:4]==b'PRG\0';blob=blob[4:]
        for name,number in [('pn_control_irqs',14),('pn_show_dialog',30),('pn_fflush',69)]:
            assert struct.unpack_from('<I',blob,symbols[name]+4)[0]==0xef000000|number
        for label,allocate,result,prefix in [('memory',0,-5920,'No validation memory.'),
                ('success',0x12000000,0,'Original container restored' if mode=='restore' else 'Current container archived'),
                ('incomplete',0x12000000,-5921,'Archive/restore incomplete.')]:
            for base in (0x11000000,0x111eab6c):
                cpu=Uc(UC_ARCH_ARM,UC_MODE_ARM);cpu.mem_map(base&~4095,65536);cpu.mem_write(base,blob)
                cpu.mem_map(0x18000000,65536);cpu.mem_map(0x12000000,65536);cpu.mem_map(0x40000000,4096)
                cpu.reg_write(UC_ARM_REG_CPSR,0x13);cpu.reg_write(UC_ARM_REG_SP,0x1800fff0);cpu.reg_write(UC_ARM_REG_LR,0x40000000)
                saved=(UC_ARM_REG_R4,UC_ARM_REG_R5,UC_ARM_REG_R6,UC_ARM_REG_R7,UC_ARM_REG_R8,UC_ARM_REG_R9,UC_ARM_REG_R10,UC_ARM_REG_R11)
                for index,register in enumerate(saved):cpu.reg_write(register,0xabc00000+index)
                calls=[];mask=7;dialogs=[]
                def ret(value=0):
                    cpu.reg_write(UC_ARM_REG_R0,value&0xffffffff);cpu.reg_write(UC_ARM_REG_PC,cpu.reg_read(UC_ARM_REG_LR))
                def utf16(address,limit):
                    assert 0x18000000<=address<address+limit*2<=0x18010000
                    words=struct.unpack('<'+'H'*limit,cpu.mem_read(address,limit*2));assert 0 in words
                    return ''.join(chr(value) for value in words[:words.index(0)])
                def hook(uc,pc,size,unused):
                    nonlocal mask
                    if pc==0x40000000:cpu.emu_stop();return
                    for name in ('pn_malloc','pn_free','pna_move','pn_control_irqs','pn_show_dialog'):
                        if pc!=base+symbols[name]:continue
                        regs=[cpu.reg_read(r) for r in (UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3)];calls.append(name)
                        if name=='pn_malloc':assert regs[0]==4096;ret(allocate)
                        elif name=='pn_free':assert regs[0]==allocate;ret()
                        elif name=='pna_move':
                            assert regs[1]==allocate and regs[3]==int(mode=='restore')
                            target=bytes(cpu.mem_read(regs[2],100)).split(b'\0')[0].decode()
                            assert target==build['paths']['archive'];ret(result)
                        elif name=='pn_control_irqs':previous=mask;mask=regs[0];ret(previous)
                        else:
                            assert regs[0]==0 and mask==0
                            assert utf16(regs[1],32)==('Restore container' if mode=='restore' else 'Archive container')
                            body=utf16(regs[2],160);assert body.startswith(prefix)
                            text,zero=struct.unpack('<2I',cpu.mem_read(regs[3],8))
                            assert zero==0 and bytes(cpu.mem_read(text,4))==b'DLG\0'
                            dialogs.append(body);ret()
                        return
                cpu.hook_add(UC_HOOK_CODE,hook)
                cpu.emu_start(base+symbols['pn_main'],0x40000004,count=30000,timeout=1000000)
                assert cpu.reg_read(UC_ARM_REG_PC)==0x40000000 and cpu.reg_read(UC_ARM_REG_R0)==result&0xffffffff
                assert cpu.reg_read(UC_ARM_REG_SP)==0x1800fff0
                assert [cpu.reg_read(register) for register in saved]==list(range(0xabc00000,0xabc00008))
                assert len(dialogs)==1 and mask==7 and calls.count('pn_control_irqs')==2
                cases.append(dict(mode=mode,path=label,load_address=hex(base),result=result,
                                  AAPCS_preserved=True,UTF16_DLG_ABI=True,interrupt_mask_restored=True,body=dialogs[0]))
    return dict(schema='si34-archive-dialog-ARM-boundary/1',passed=True,build=pin(path),tester=pin(Path(__file__)),cases=cases,
                e_fflush=69,original_OS_executed=False,filesystem_semantics_qualified=False,
                boundary='actual compiled pn_main/message; allocation, move result and public dialog SDK entries intercepted')


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--build',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True);args=parser.parse_args();result=verify(args.build)
    with args.output.open('x') as file:json.dump(result,file,indent=2);file.write('\n')
    print(json.dumps(pin(args.output)))
