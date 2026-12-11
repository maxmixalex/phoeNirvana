#!/usr/bin/env python3
"""Execute the exact original/patched ARM cleanup with a bounded allocator stub.

This validates the cleanup's machine-code ABI and ownership order. It is not a
full-system allocation, ordinary-application, or physical execution test.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_HOOK_CODE, UC_HOOK_MEM_WRITE
from unicorn.arm_const import (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2,
    UC_ARM_REG_R3, UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7,
    UC_ARM_REG_R8, UC_ARM_REG_R9, UC_ARM_REG_R10, UC_ARM_REG_R11, UC_ARM_REG_R12,
    UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_CPSR)
from si34_cm24_cleanup import BASE, START, FIELDS, apply_cleanup_patch, sha

REGS=[UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3,UC_ARM_REG_R4,
      UC_ARM_REG_R5,UC_ARM_REG_R6,UC_ARM_REG_R7,UC_ARM_REG_R8,UC_ARM_REG_R9,
      UC_ARM_REG_R10,UC_ARM_REG_R11,UC_ARM_REG_R12]
OBJECT, SP, STOP = 0x20001000, 0x20010000, 0x30000000
STATE_FIELDS=(0x34,0x38,0x3c,0x40,0x44)


def execute(image, mask, fixed, null_object=False):
    u=Uc(UC_ARCH_ARM,UC_MODE_ARM)
    u.mem_map(BASE,(len(image)+4095)&~4095);u.mem_write(BASE,bytes(image))
    u.mem_map(0x20000000,0x20000);u.mem_map(STOP,4096)
    initial=bytearray(bytes((0xa5,))*0x80)
    pointers={field:(0x21000000+i*0x1000 if mask&(1<<i) else 0)
              for i,field in enumerate(FIELDS)}
    for field,ptr in pointers.items():struct.pack_into('<I',initial,field,ptr)
    u.mem_write(OBJECT,bytes(initial));calls=[];writes=[];steps=[0]
    def code(uc, address, size, _):
        steps[0]+=1
        if address==0x104214d8:
            # External allocator-validator boundary: all non-NULL synthetic
            # addresses denote dynamic allocations. NULL uses actual code.
            uc.reg_write(UC_ARM_REG_R0,1);uc.reg_write(UC_ARM_REG_PC,uc.reg_read(UC_ARM_REG_LR))
        elif address==0x103a8eec:
            ptr=uc.reg_read(UC_ARM_REG_R0)
            fields=[f for f,p in pointers.items() if p==ptr and p]
            if len(fields)!=1:raise AssertionError('unexpected allocator argument')
            field=fields[0];current=struct.unpack('<I',uc.mem_read(OBJECT+field,4))[0]
            if fixed and current!=0:raise AssertionError('pointer not cleared before free')
            calls.append(dict(pointer=hex(ptr),field=field,field_value_before_free=current,
                              stack_aligned_8=uc.reg_read(UC_ARM_REG_SP)%8==0))
            uc.reg_write(UC_ARM_REG_R0,0);uc.reg_write(UC_ARM_REG_PC,uc.reg_read(UC_ARM_REG_LR))
    def write(uc, access, address, size, value, _):
        if OBJECT<=address<OBJECT+len(initial):writes.append(dict(offset=address-OBJECT,size=size,value=value))
    u.hook_add(UC_HOOK_CODE,code);u.hook_add(UC_HOOK_MEM_WRITE,write)
    results=[]
    for iteration in range(3):
        sentinels={r:0x44000000+i*0x1111 for i,r in enumerate(REGS)}
        for r,v in sentinels.items():u.reg_write(r,v)
        u.reg_write(UC_ARM_REG_CPSR,0x60000013)
        u.reg_write(UC_ARM_REG_R0,0 if null_object else OBJECT)
        u.reg_write(UC_ARM_REG_SP,SP);u.reg_write(UC_ARM_REG_LR,STOP)
        before_calls=len(calls)
        u.emu_start(START,STOP,count=4096)
        if u.reg_read(UC_ARM_REG_PC)!=STOP:raise AssertionError('did not return within bound')
        if any(u.reg_read(r)!=sentinels[r] for r in REGS[4:12]):raise AssertionError('callee-saved register changed')
        if u.reg_read(UC_ARM_REG_SP)!=SP:raise AssertionError('stack pointer changed')
        if u.reg_read(UC_ARM_REG_R0)!=(0xfffffffe if null_object else 0):raise AssertionError('return status changed')
        expected=0 if null_object or (fixed and iteration) else mask.bit_count()
        if len(calls)-before_calls!=expected:raise AssertionError('unexpected non-NULL free count')
        expected_object=bytearray(initial)
        if not null_object:
            for field in STATE_FIELDS:struct.pack_into('<I',expected_object,field,0)
            if fixed:
                for field in FIELDS:struct.pack_into('<I',expected_object,field,0)
        if u.mem_read(OBJECT,len(initial))!=expected_object:raise AssertionError('unintended object write')
        results.append(dict(iteration=iteration,non_null_free_calls=len(calls)-before_calls,
                            final_cpsr=hex(u.reg_read(UC_ARM_REG_CPSR))))
    if not all(x['stack_aligned_8'] for x in calls):raise AssertionError('unaligned nested call')
    return dict(mask=mask,null_object=null_object,patched=fixed,instructions=steps[0],
                iterations=results,allocator_calls=calls,object_writes=writes,
                preserved_r4_r11_and_sp=True)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--raw',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
    a=p.parse_args();raw=a.raw.read_bytes();patched=bytearray(raw);receipt=apply_cleanup_patch(patched,raw)
    cases=[]
    for mask in (0,1,0b10101,0b11111):
        old=execute(raw,mask,False);new=execute(patched,mask,True)
        # For repeated calls the intentionally removed second/third frees can
        # change caller-scratch flags. First invocation must retain observed
        # exit NZCV/control bits for each original pointer-presence pattern.
        if old['iterations'][0]['final_cpsr']!=new['iterations'][0]['final_cpsr']:
            raise AssertionError('first-invocation flags differ')
        cases += [old,new]
    cases += [execute(raw,31,False,True),execute(patched,31,True,True)]
    rejected=[]
    invalid=bytearray(raw);invalid[0]^=1
    for name,source,image in [('wrong-whole-image',bytes(invalid),bytearray(raw)),
                              ('changed-cleanup-precondition',raw,bytearray(patched))]:
        before=sha(image)
        try:apply_cleanup_patch(image,source)
        except ValueError:pass
        else:raise AssertionError('invalid patch input accepted')
        if sha(image)!=before:raise AssertionError('failed patch changed image')
        rejected.append(name)
    d=dict(schema='si34-CM24-cleanup-ARM-ABI-test/1',passed=True,cases=cases,
        invalid_inputs_rejected_without_mutation=rejected,patch_receipt=receipt,
        test_sha256=sha(Path(__file__).read_bytes()),
        allocator_validator_and_free_are_test_stubs=True,
        native_free_NULL_code_executed=True,full_system_qualified=False)
    a.output.parent.mkdir(parents=True,exist_ok=True)
    with a.output.open('x') as f:json.dump(d,f,indent=2);f.write('\n')
    print(json.dumps(dict(passed=True,cases=len(cases),invalid_inputs_rejected=len(rejected))))


if __name__=='__main__':main()
