#!/usr/bin/env python3
"""Execute the independent CX decoder ARM ELF in bounded component memory.

Only the actual decoded extent, read-only packed input and 128KiB SRAM are
accessible. All DRAM lies in the independently measured CX 64MiB aperture.
This runs no OS, MMIO, native file service, Launcher or machine model.
"""
import argparse
import gc
import hashlib
import io
import json
from pathlib import Path
import resource
import struct
import time
import zlib
from elftools.elf.elffile import ELFFile
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_ARM,UC_PROT_ALL,UC_PROT_READ,UC_PROT_WRITE,UC_HOOK_MEM_INVALID
from unicorn.arm_const import UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3,UC_ARM_REG_SP,UC_ARM_REG_LR,UC_ARM_REG_PC,UC_ARM_REG_CPSR
from verify_cx64_original_baseline import pin,require
from cx64_compressed_payload import inspect,BASE,INPUT_BASE,INPUT_END,OUTPUT_END


def verify(build_path,output):
    out=Path(output).resolve();out.mkdir(parents=True,exist_ok=False)
    build=json.loads(Path(build_path).read_text())
    require(build['tests']['passed']==6 and build['tests']['exact_raw_bytes_equal'],'host decoder evidence required')
    for key in ('ARM_elf','payload','raw'):require(pin(build[key]['path'])==build[key],'decoder input changed')
    payload=Path(build['payload']['path']).read_bytes();info=inspect(payload);raw_bytes=info['raw_bytes']
    require(raw_bytes>24*1024*1024 and BASE+raw_bytes<OUTPUT_END,'must exercise expanded actual output')
    elf=ELFFile(io.BytesIO(Path(build['ARM_elf']['path']).read_bytes()))
    symbols={s.name:s['st_value']for s in elf.get_section_by_name('.symtab').iter_symbols()}
    sram=0xa4000000;end=sram+0x20000;stop=end-4
    u=Uc(UC_ARCH_ARM,UC_MODE_ARM);hooks=[];faults=[];cases=[]
    mapped_raw=(raw_bytes+4095)&~4095;mapped_input=(len(payload)+4095)&~4095
    u.mem_map(BASE,mapped_raw,UC_PROT_READ|UC_PROT_WRITE)
    u.mem_map(INPUT_BASE,mapped_input,UC_PROT_READ)
    u.mem_map(sram,0x20000,UC_PROT_ALL)
    u.mem_write(INPUT_BASE,payload)
    for seg in elf.iter_segments():
        if seg['p_type']!='PT_LOAD' or not seg['p_memsz']:continue
        a,n=seg['p_vaddr'],seg['p_memsz'];require(sram<=a<a+n<=symbols['__stack_bottom'],'ARM ELF SRAM bound')
        u.mem_write(a,seg.data())
    u.mem_write(symbols['__stack_bottom'],b'\xa5'*8192)
    # A distinct return site is outside the component's linked static extent.
    u.mem_write(stop,struct.pack('<I',0xeafffffe))
    def invalid(uc,access,address,size,value,unused):
        faults.append(dict(access=access,address=address,bytes=size,value=value));return False
    hooks.append(u.hook_add(UC_HOOK_MEM_INVALID,invalid))
    marker=b'\xa5'*4096
    u.mem_write(BASE,marker);u.mem_write(BASE+raw_bytes-4096,marker)
    if mapped_raw>raw_bytes:u.mem_write(BASE+raw_bytes,b'\xa5'*(mapped_raw-raw_bytes))
    def call(label,source=INPUT_BASE,size=len(payload),capacity=OUTPUT_END-BASE,expected=0):
        for reg,value in ((UC_ARM_REG_R0,source),(UC_ARM_REG_R1,size),(UC_ARM_REG_R2,BASE),(UC_ARM_REG_R3,capacity),
                          (UC_ARM_REG_SP,stop&~7),(UC_ARM_REG_LR,stop),(UC_ARM_REG_CPSR,0xd3)):
            u.reg_write(reg,value)
        started=time.monotonic();pc=symbols['pncp_decode'];slices=0
        while True:
            u.emu_start(pc,stop,timeout=5_000_000);pc=u.reg_read(UC_ARM_REG_PC);slices+=1
            if pc==stop:break
            elapsed=time.monotonic()-started
            progress=dict(case=label,seconds=round(elapsed,3),pc=hex(pc),five_second_slices=slices)
            (out/'PROGRESS.json').write_text(json.dumps(progress,indent=2)+'\n')
            if slices%6==0:print(json.dumps(progress),flush=True)
            require(elapsed<900,'ARM component bounded wall time exceeded')
        result=u.reg_read(UC_ARM_REG_R0);require(result==expected,label+' result '+str(result))
        cases.append(dict(name=label,result=result,seconds=round(time.monotonic()-started,3)))
        if expected:
            require(bytes(u.mem_read(BASE,4096))==marker and bytes(u.mem_read(BASE+raw_bytes-4096,4096))==marker,'early rejection wrote output')
    try:
        call('below-input',source=INPUT_BASE-4,expected=1)
        call('RAM-end',source=INPUT_END,expected=1)
        call('input-crosses-RAM-end',source=INPUT_END-128,expected=1)
        call('whole-input-window-disallowed',size=INPUT_END-INPUT_BASE,expected=1)
        call('short-header',size=145,expected=1)
        call('short-output',capacity=raw_bytes-1,expected=3)
        header=bytearray(payload[:128]);struct.pack_into('<I',header,108,2);struct.pack_into('<I',header,104,0);struct.pack_into('<I',header,104,zlib.crc32(header))
        u.mem_write(INPUT_BASE,bytes(header));call('foreign-model-CM',expected=3);u.mem_write(INPUT_BASE,payload[:128])
        call('actual-large-CX64-payload')
        digest=hashlib.sha256();exact=True
        with Path(build['raw']['path']).open('rb')as f:
            for offset in range(0,raw_bytes,1<<20):
                chunk=bytes(u.mem_read(BASE+offset,min(1<<20,raw_bytes-offset)));digest.update(chunk)
                exact=exact and f.read(len(chunk))==chunk
            require(not f.read(1),'raw extent changed')
        require(exact and digest.hexdigest()==info['raw_sha256'],'actual ARM decoded output differs')
        require(bytes(u.mem_read(INPUT_BASE,len(payload)))==payload,'ARM modified read-only input')
        if mapped_raw>raw_bytes:require(bytes(u.mem_read(BASE+raw_bytes,mapped_raw-raw_bytes))==b'\xa5'*(mapped_raw-raw_bytes),'tail canary changed')
        stack=bytes(u.mem_read(symbols['__stack_bottom'],8192-8));first=next((i for i,x in enumerate(stack)if x!=0xa5),len(stack))
        require(first>0 and not faults,'SRAM stack exceeded or invalid memory access')
        result=dict(schema='cx64-decoder-ARM64MiB-component/1',passed=True,build=pin(build_path),observer=pin(__file__),cases=cases,
            exact_raw_bytes_equal=exact,raw_sha256=digest.hexdigest(),raw_bytes=raw_bytes,packed_bytes=len(payload),
            SRAM_static_bytes=symbols['__component_end']-sram,SRAM_stack_touched_bytes=8192-first,
            DRAM_ranges=[dict(start=BASE,end=BASE+mapped_raw,permissions='rw'),dict(start=INPUT_BASE,end=INPUT_BASE+mapped_input,permissions='r')],
            RAM_aperture=dict(start=BASE,end=INPUT_END,bytes=64*1024*1024),unmapped_gaps_and_above_RAM_trap=True,
            invalid_accesses=faults,peak_RSS_KiB=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
            actual_ARM_decoder_executed=True,guest_OS_boot_executed=False,ordinary_Launcher_executed=False,
            complete_machine_model_executed=False,physical_execution=False,OS64_runtime_qualified=False)
        (out/'RESULT.json').write_text(json.dumps(result,indent=2)+'\n')
        return result
    finally:
        for hook in hooks:u.hook_del(hook)
        u = None;gc.collect()


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--build',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
    a=p.parse_args();r=verify(a.build,a.output);print(json.dumps(dict(passed=r['passed'],cases=len(r['cases']),peak_RSS_KiB=r['peak_RSS_KiB'])))
