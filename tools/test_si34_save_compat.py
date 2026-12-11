#!/usr/bin/env python3
"""Execute the ARM probe ABI against explicit native-API stubs, never fake media proof."""
import argparse
import json
from pathlib import Path
import struct
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_HOOK_CODE
from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3
from unicorn.arm_const import UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7
from unicorn.arm_const import UC_ARM_REG_R8, UC_ARM_REG_R9, UC_ARM_REG_R10, UC_ARM_REG_R11
from unicorn.arm_const import UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC
from si34_cm24_save import elf_image, apply_save_patch, START
from verify_si2_runtime_state import pin

A,B='/__pn34_rename_a.tmp','/__pn34_rename_b.tmp'
CALLEE=(UC_ARM_REG_R4,UC_ARM_REG_R5,UC_ARM_REG_R6,UC_ARM_REG_R7,
        UC_ARM_REG_R8,UC_ARM_REG_R9,UC_ARM_REG_R10,UC_ARM_REG_R11)


def exercise(elf, case):
    page,symbols,_=elf_image(elf)
    u=Uc(UC_ARCH_ARM,UC_MODE_ARM)
    u.mem_map(0x10000000,32<<20);u.mem_write(START,bytes(page))
    u.mem_map(0x18000000,65536);u.mem_map(0x20000000,4096)
    files={A:b'USER-COLLISION'} if case=='existing-name' else {}
    handles={};calls=[];stack=0x1800f000;sentinel=0x20000000

    def string(address):
        data=bytes(u.mem_read(address,256))
        return data.split(b'\0')[0].decode('ascii')

    def hook(cpu,address,size,user):
        if address==sentinel:
            cpu.emu_stop();return
        if address not in (0x10020f50,0x10424bf4,0x10424760,0x10424170,0x104240d8,0x1042403c,0x1049420c):
            return
        assert cpu.reg_read(UC_ARM_REG_SP)%8==0, 'native-call stack is not AAPCS aligned'
        r=[cpu.reg_read(reg) for reg in (UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3)]
        calls.append(address)
        if address==0x10020f50:
            path,mode=string(r[0]),string(r[1]);assert path in (A,B)
            if mode=='rb' and path not in files:value=0
            else:
                assert mode in ('rb','wb')
                if mode=='wb':files[path]=b''
                value=0x11000000+4*(len(handles)+1);handles[value]=(path,mode)
        elif address==0x10424bf4:
            path,mode=handles[r[3]];assert mode=='wb'
            value=0 if case=='short-write' else r[2]
            files[path]+=bytes(cpu.mem_read(r[0],value*r[1]))
        elif address==0x10424760:
            path,mode=handles[r[3]];assert mode=='rb'
            payload=files[path][:r[1]*r[2]];cpu.mem_write(r[0],payload);value=len(payload)//r[1]
        elif address==0x1042403c:
            del handles[r[0]];value=0
        elif address in (0x10424170,0x104240d8):
            assert r[0] in handles;value=0
        else:
            source,target=string(r[0]),string(r[1]);assert source==A and target==B
            if case=='replace-supported':files[B]=files.pop(A);value=0
            else:value=0xffffffff
        cpu.reg_write(UC_ARM_REG_R0,value)
        cpu.reg_write(UC_ARM_REG_PC,cpu.reg_read(UC_ARM_REG_LR))

    u.hook_add(UC_HOOK_CODE,hook)
    seeds=[0x55000000+i for i in range(len(CALLEE))]
    for reg,value in zip(CALLEE,seeds):u.reg_write(reg,value)
    u.reg_write(UC_ARM_REG_SP,stack);u.reg_write(UC_ARM_REG_LR,sentinel)
    u.reg_write(UC_ARM_REG_R0,0x117a1138);u.reg_write(UC_ARM_REG_R1,0x18000100)
    u.mem_write(0x18000100,b'/existing-user-document.tns\0')
    u.emu_start(symbols['pn34_save_probe'],sentinel,count=10000)
    assert u.reg_read(UC_ARM_REG_PC)==sentinel and u.reg_read(UC_ARM_REG_R0)==0
    assert u.reg_read(UC_ARM_REG_SP)==stack and [u.reg_read(x) for x in CALLEE]==seeds
    assert not handles, 'a probe file handle leaked'
    values=struct.unpack('<13I',bytes(u.mem_read(symbols['pn34_save_probe_result'],52)))
    assert values[4]==1
    if case=='replace-supported':assert values[11]==1 and files=={B:b'AAAA'}
    if case=='replace-rejected':assert values[11]==0 and files=={A:b'AAAA',B:b'BBBB'}
    if case=='existing-name':assert values[12]==1 and files=={A:b'USER-COLLISION'}
    if case=='short-write':assert values[12]==1 and files=={A:b''}
    old_calls=len(calls)
    u.reg_write(UC_ARM_REG_SP,stack);u.reg_write(UC_ARM_REG_LR,sentinel)
    u.emu_start(symbols['pn34_save_probe'],sentinel,count=10000)
    assert len(calls)==old_calls and u.reg_read(UC_ARM_REG_R0)==0
    return dict(case=case,passed=True,native_api_stub_calls=len(calls),result_words=list(values),
        preserved_r4_r11=True,preserved_stack=True,native_call_stack_aligned=True,
        no_user_filename_opened=True,repeated_invocation_performs_no_io=True)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--manifest',type=Path,required=True)
    parser.add_argument('--runtime',type=Path,required=True)
    parser.add_argument('--raw',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args();manifest=json.loads(args.manifest.read_text())
    cases=[exercise(Path(manifest['elf']['path']),c) for c in
           ('replace-supported','replace-rejected','existing-name','short-write')]
    runtime=json.loads(args.runtime.read_text());original=args.raw.read_bytes()
    image=Path(runtime['model_image']['path']).read_bytes()
    rejected=[]
    for name in ('wrong-original-hash','overlapping-gateway','occupied-page'):
        candidate=bytearray(image);raw=original;end=runtime['symbols']['__pnsi_end']
        if name=='wrong-original-hash':raw=original[:-1]+bytes([original[-1]^1])
        if name=='overlapping-gateway':end=START+4
        if name=='occupied-page':candidate[START-0x10000000]=1
        before=bytes(candidate)
        try:apply_save_patch(candidate,raw,args.manifest,end)
        except ValueError:assert bytes(candidate)==before;rejected.append(name)
        else:raise AssertionError('unsafe prerequisite admitted: '+name)
    receipt=dict(schema='si34-CM24-save-probe-ARM-ABI/1',passed=True,cases=cases,
        prerequisite_rejections_without_mutation=rejected,manifest=pin(args.manifest),
        runtime=pin(args.runtime),raw=pin(args.raw),test=pin(__file__),
        native_file_APIs_are_host_stubs=True,actual_native_rename_qualified=False,
        full_system_or_hardware_pass=False)
    args.output.parent.mkdir(parents=True,exist_ok=True)
    with args.output.open('x') as f:json.dump(receipt,f,indent=2);f.write('\n')
    print(json.dumps(dict(passed=True,cases=len(cases),rejections=len(rejected))))


if __name__=='__main__':main()
