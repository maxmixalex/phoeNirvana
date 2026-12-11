#!/usr/bin/env python3
"""Run the project root producer against an unchanged returned-stock RAM input.

All execution is an isolated ARM component on a new RAM copy. Negative controls
explicitly alter only that copy or one resolver result. Input files are read
only; no media backend is attached, no original code is patched, and no
ordinary-launch qualification is claimed.
"""
import argparse
import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess
from elftools.elf.elffile import ELFFile
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_ARM,UC_HOOK_CODE
import unicorn.arm_const as arm
from read_si34_power_endpoint_v3 import read_endpoint
from si2_stock31_service import pin

ROOT=Path(__file__).resolve().parents[1]
BASE,PROBE,STOP,STACK=0x10000000,0x30000000,0x21000000,0x303fff00
REGS=[getattr(arm,'UC_ARM_REG_R'+str(i)) for i in range(4)]
SAVED=[getattr(arm,'UC_ARM_REG_R'+str(i)) for i in range(4,12)]

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for key in ('endpoint','raw','compiler','output'):parser.add_argument('--'+key,type=Path,required=True)
    parser.add_argument('--launcher-arguments',action='store_true',
        help='also exercise the bounded Launcher-only ordinary Ndless argument adapter')
    a=parser.parse_args();out=a.output.resolve();out.mkdir(exist_ok=False)
    raw=a.raw.read_bytes()
    assert pin(a.raw)['sha256']=='c4adaaf100a51a015587ed788f32fad77c4452dca1cc94ca644db08de5a3477d'
    ram,sram,provenance=read_endpoint(a.endpoint)
    assert len(ram)==0x2000000
    for address,size in ((0x10005d40,8),(0x1036a0e8,20),(0x10368888,64),(0x1036d4bc,64)):
        assert ram[address-BASE:address-BASE+size]==raw[address-BASE:address-BASE+size]
    saved=out/'source';saved.mkdir()
    sources=[]
    for rel in ('src/nest/pn_nest_handoff.c','src/nest/pn_nest_handoff.h','legacy/CM24/source/boot/compressed/memory.c'):
        path=ROOT/rel;dest=saved/path.name;dest.write_bytes(path.read_bytes());sources.append(pin(dest))
    extra=[]
    if a.launcher_arguments:
        for rel in ('src/launcher_v2/pn_nest_setup_capacity31.c','src/launcher_v2/pn_nest_setup_capacity31.h',
                    'src/nest/pn_nest_handoff.h','src/nest/pn_nest_setup31.h','src/nest/pn_nest_capacity.h'):
            path=ROOT/rel;dest=saved/rel;dest.parent.mkdir(parents=True,exist_ok=True)
            dest.write_bytes(path.read_bytes());sources.append(pin(dest))
        extra=['-Wl,-u,pnnest_launcher_capture31',str(saved/'src/launcher_v2/pn_nest_setup_capacity31.c')]
    linker=out/'producer.ld';linker.write_text('ENTRY(pnnest_handoff_capture_native)\nPHDRS { text PT_LOAD FLAGS(5); data PT_LOAD FLAGS(6); }\nSECTIONS { . = 0x30000000; .text : { *(.text*) *(.rodata*) } :text . = ALIGN(4096); .data : { *(.data*) } :data .bss (NOLOAD) : { *(.bss*) *(COMMON) } :data ASSERT(. < 0x30006000, "producer bounds") /DISCARD/ : { *(.ARM.exidx*) *(.ARM.extab*) *(.comment) } }\n')
    binary=out/'producer.elf'
    command=[str(a.compiler),'-std=c11','-Os','-mcpu=arm926ej-s','-marm','-ffreestanding','-fno-builtin',
        '-fno-stack-protector','-ffunction-sections','-fdata-sections','-fno-unwind-tables','-fno-asynchronous-unwind-tables',
        '-Wall','-Wextra','-Werror','-nostdlib','-Wl,--build-id=none','-Wl,--gc-sections','-Wl,-T,'+str(linker),
        '-I'+str(saved),str(saved/'pn_nest_handoff.c'),str(saved/'memory.c'),*extra,'-o',str(binary)]
    built=subprocess.run(command,capture_output=True,text=True);(out/'build.log').write_text(built.stdout+built.stderr);built.check_returncode()
    elf=ELFFile(io.BytesIO(binary.read_bytes()));symbols={s.name:s['st_value'] for s in elf.get_section_by_name('.symtab').iter_symbols() if s.name}
    cases=[]
    variants=['actual_handle1','mount_handle_changed','drive_handle_changed','wrong_open_table',
              'wrong_drive_magic','inactive_drive','second_drive','invalid_drive_head','replaced_resolver_mount']
    if a.launcher_arguments:
        variants+=['ordinary_ndless_double_slash','case_double_slash','third_slash','network_host',
                   'documents_lookalike','internal_empty','dotdot','device_path']
    for variant in variants:
        u=Uc(UC_ARCH_ARM,UC_MODE_ARM);u.mem_map(BASE,len(ram));u.mem_write(BASE,ram)
        u.mem_map(PROBE,0x400000);u.mem_map(STOP,4096)
        for segment in elf.iter_segments():
            if segment['p_type']=='PT_LOAD' and segment['p_memsz']:
                address,size,file_size=(segment[k] for k in ('p_vaddr','p_memsz','p_filesz'))
                assert PROBE<=address<address+size<PROBE+0x6000
                u.mem_write(address,segment.data()+bytes(size-file_size))
        def word(address):return struct.unpack('<I',u.mem_read(address,4))[0]
        def string(address):return bytes(u.mem_read(address,256)).split(b'\0')[0].decode('utf-8')
        calls=[];fs=[]
        watched={0x10395630,0x1039577c,0x10395998,0x10396060,0x10396164,0x10396518,0x103963dc}
        u.hook_add(UC_HOOK_CODE,lambda machine,address,size,unused:fs.append(address) if address in watched else None)
        def call(address,*values):
            u.reg_write(arm.UC_ARM_REG_CPSR,0x13)
            u.reg_write(arm.UC_ARM_REG_SP,STACK);u.reg_write(arm.UC_ARM_REG_LR,STOP)
            for reg,value in zip(REGS,list(values)+[0]*4):u.reg_write(reg,value)
            for i,reg in enumerate(SAVED):u.reg_write(reg,0xabb00000+i)
            u.emu_start(address,STOP,count=10000000,timeout=20000000)
            preserved=u.reg_read(arm.UC_ARM_REG_PC)==STOP and u.reg_read(arm.UC_ARM_REG_SP)==STACK and all(
                u.reg_read(reg)==0xabb00000+i for i,reg in enumerate(SAVED))
            assert preserved
            result=u.reg_read(arm.UC_ARM_REG_R0);calls.append(dict(entry=address,result=result,ABI_preserved=preserved))
            return result
        docs=string(call(0x10005d40));assert call(0x1036a0e8)==0
        assert docs.startswith('/') and len(docs.encode())<220
        u.mem_write(PROBE+0x6000,docs.encode()+b'\0')
        call(0x10368888,PROBE+0x6200,PROBE+0x6000)
        mount=call(0x1036d4bc,PROBE+0x6200);table=word(mount);drive=word(0x10b22ed0)
        handle=struct.unpack('<H',u.mem_read(mount+22,2))[0]
        assert handle==1 and struct.unpack('<H',u.mem_read(drive+0x21c,2))[0]==handle
        assert word(table+16)==0x10395630 and word(drive+16)==0x55aaaa55
        program=docs.rstrip('/')+'/phoenirvana/launcher-r7.tns'
        if variant in ('ordinary_ndless_double_slash','case_double_slash'):program='/'+program
        if variant=='case_double_slash':program=program.replace('documents','DOCUMENTS')
        if variant=='third_slash':program='//'+program
        if variant=='network_host':program='//host'+program
        if variant=='documents_lookalike':program='/'+program.replace('/documents/','/documents2/')
        if variant=='internal_empty':program='/'+program.replace('/phoenirvana/','//phoenirvana/')
        if variant=='dotdot':program='/'+program.replace('/phoenirvana/','/../phoenirvana/')
        if variant=='device_path':program='A:'+program
        program=program.encode()+b'\0'
        u.mem_write(PROBE+0x6400,program);u.mem_write(PROBE+0x6800,b'\xcc'*544)
        mutations=[]
        def alter(address,data):u.mem_write(address,data);mutations.append(dict(address=address,bytes=data.hex()))
        if variant=='mount_handle_changed':alter(mount+22,struct.pack('<H',2))
        if variant=='drive_handle_changed':alter(drive+0x21c,struct.pack('<H',0))
        if variant=='wrong_open_table':alter(table+16,struct.pack('<I',0x10395634))
        if variant=='wrong_drive_magic':alter(drive+16,bytes(4))
        if variant=='inactive_drive':alter(drive+0x220,bytes(4))
        if variant=='second_drive':alter(drive+4,struct.pack('<I',drive))
        if variant=='invalid_drive_head':alter(0x10b22ed0,struct.pack('<I',0x11fffff0))
        if variant=='replaced_resolver_mount':
            counter=[0]
            def entering(machine,address,size,unused):
                counter[0]+=1
                if counter[0]==2:
                    return_pc=machine.reg_read(arm.UC_ARM_REG_LR)
                    def replaced(machine,address,size,unused):machine.reg_write(arm.UC_ARM_REG_R0,mount+4)
                    machine.hook_add(UC_HOOK_CODE,replaced,begin=return_pc,end=return_pc)
            u.hook_add(UC_HOOK_CODE,entering,begin=0x1036d4bc,end=0x1036d4bc)
        old_result=None
        if variant=='ordinary_ndless_double_slash':
            old_result=call(symbols['pnnest_handoff_capture_native'],PROBE+0x6800,0x700,PROBE+0x6400,0x102dc6b0)
            assert old_result==((-6101)&0xffffffff)and bytes(u.mem_read(PROBE+0x6800,544))==b'\xcc'*544
        entry='pnnest_launcher_capture31'if a.launcher_arguments else'pnnest_handoff_capture_native'
        result=call(symbols[entry],PROBE+0x6800,0x700,PROBE+0x6400,0x102dc6b0)
        record=bytes(u.mem_read(PROBE+0x6800,544))
        assert not fs
        if variant in ('actual_handle1','ordinary_ndless_double_slash','case_double_slash'):
            assert result==0 and struct.unpack_from('<6I',record)==(0x524e4e50,1,544,0x700,0x102dc6b0,1)
            assert record[32:288].split(b'\0')[0].endswith(b'\\phoenirvana\\nest\\')
        else:assert result==((-6101)&0xffffffff) and record==b'\xcc'*544
        cases.append(dict(name=variant,passed=True,actual_mount=mount,actual_drive=drive,actual_handle=handle,
            calls=calls,program_argument=program[:-1].decode(),unadapted_double_slash_result=old_result,
            filesystem_operation_calls=fs,negative_RAM_mutations=mutations,
            negative_resolver_result_replaced=variant=='replaced_resolver_mount'))
    report=dict(schema='nest-stock31-handoff-component/1',passed=True,endpoint=provenance,raw=pin(a.raw),
        source=sources,tool=pin(__file__),compiler=pin(a.compiler),command=command,elf=pin(binary),cases=cases,
        input_RAM_sha256=hashlib.sha256(ram).hexdigest(),input_SRAM_sha256=hashlib.sha256(sram).hexdigest(),
        input_files_read_only=True,media_backend_attached=False,raw_code_patched=False,ordinary_Launcher_qualified=False)
    report['launcher_argument_adapter_tested']=a.launcher_arguments
    (out/'RESULT.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(report=str(out/'RESULT.json'),cases=len(cases),passed=True)))

if __name__=='__main__':main()
