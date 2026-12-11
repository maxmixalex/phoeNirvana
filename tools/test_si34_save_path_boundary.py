#!/usr/bin/env python3
"""Original ARM path conversion and compiled save-path admission regression.

The production resolver is linked unchanged with unused sections discarded.
Original converter/current-drive-wrapper instructions run on fixture strings;
only the default-drive service is a host substitute returning A. This neither
executes native file operations nor qualifies ordinary UI saves or recovery.
"""
import argparse
import io
import json
from pathlib import Path
import shutil
import subprocess

from elftools.elf.elffile import ELFFile
import unicorn as uc
import unicorn.arm_const as ar
from si34_cm24_return import pin,check,RAW_SHA

ROOT=Path(__file__).resolve().parents[1]
BASE,HOST,CODE,STOP=0x10000000,0x18000000,0x20000000,0x20010000
PATH,OUT,SP=HOST+0x1000,HOST+0x3000,HOST+0xf000

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--raw',type=Path,required=True)
    p.add_argument('--compiler',type=Path,default=Path('arm-none-eabi-gcc'))
    p.add_argument('--output',type=Path,required=True);a=p.parse_args()
    check(pin(a.raw)['sha256']==RAW_SHA,'exact CM24 original required')
    out=a.output.resolve();out.mkdir(parents=True,exist_ok=False)
    compiler=Path(shutil.which(str(a.compiler)) or a.compiler).resolve(strict=True)
    elf_path=out/'resolver.elf'
    command=[str(compiler),'-std=c11','-Os','-mcpu=arm926ej-s','-marm',
        '-ffreestanding','-fno-builtin','-ffunction-sections','-fdata-sections',
        '-fno-unwind-tables','-fno-asynchronous-unwind-tables','-Wall','-Wextra',
        '-Werror','-nostdlib','-I'+str(ROOT/'src/save_service'),'-I'+str(ROOT/'src/lifecycle'),
        '-Wl,--build-id=none,--gc-sections,-e,pnsp_resolve_paths,-Ttext='+hex(CODE),
        str(ROOT/'src/save_service/cm24_save_publish.c'),
        str(ROOT/'src/save_service/pn_save_replace.c'),'-o',str(elf_path)]
    build=subprocess.run(command,capture_output=True)
    (out/'build.stdout').write_bytes(build.stdout);(out/'build.stderr').write_bytes(build.stderr)
    build.check_returncode();elf=ELFFile(io.BytesIO(elf_path.read_bytes()))
    symbols={s.name:s['st_value'] for s in elf.get_section_by_name('.symtab').iter_symbols() if s.name}
    u=uc.Uc(uc.UC_ARCH_ARM,uc.UC_MODE_ARM);u.ctl_set_cpu_model(ar.UC_CPU_ARM_926)
    u.mem_map(BASE,0x2000000);u.mem_write(BASE,a.raw.read_bytes())
    u.mem_map(HOST,0x10000);u.mem_map(CODE,0x20000)
    for segment in elf.iter_segments():
        if segment['p_type']=='PT_LOAD' and segment['p_filesz']:
            start=segment['p_vaddr'];data=segment.data()
            # The ELF header-only load can precede -Ttext. It is not code/data
            # referenced by this freestanding resolver and is omitted.
            if start>=CODE:u.mem_write(start,data)
    default_calls=0
    def code(cpu,pc,size,unused):
        nonlocal default_calls
        if pc==0x10496bd8:
            default_calls+=1;cpu.reg_write(ar.UC_ARM_REG_R0,0)
            cpu.reg_write(ar.UC_ARM_REG_PC,cpu.reg_read(ar.UC_ARM_REG_LR))
    u.hook_add(uc.UC_HOOK_CODE,code)
    def call(entry,args):
        u.reg_write(ar.UC_ARM_REG_CPSR,0x13);u.reg_write(ar.UC_ARM_REG_SP,SP)
        u.reg_write(ar.UC_ARM_REG_LR,STOP)
        for i in range(4,12):u.reg_write(getattr(ar,'UC_ARM_REG_R'+str(i)),0xabc00000+i)
        for i,value in enumerate(args):u.reg_write(getattr(ar,'UC_ARM_REG_R'+str(i)),value)
        u.emu_start(entry,STOP,count=1000000)
        check(u.reg_read(ar.UC_ARM_REG_PC)==STOP and u.reg_read(ar.UC_ARM_REG_SP)==SP,'ARM return/stack')
        check(all(u.reg_read(getattr(ar,'UC_ARM_REG_R'+str(i)))==0xabc00000+i for i in range(4,12)),
              'callee-saved registers')
        return u.reg_read(ar.UC_ARM_REG_R0)
    conversions=[]
    for count in (253,254,255):
        source=b'/'+b'x'*(count-1);u.mem_write(PATH,source+b'\0');u.mem_write(OUT,b'\xa5'*512)
        call(0x10493a78,[OUT,PATH]);actual=bytes(u.mem_read(OUT,512))
        expected=b'A:\\'+source[1:]+b'\0'
        check(actual[:len(expected)]==expected and actual[len(expected):]==b'\xa5'*(512-len(expected)),
              'original converter exact bytes and write extent')
        conversions.append(dict(canonical_bytes=count,converted_bytes_with_NUL=len(expected),
            bytes_beyond_native_256_buffer=max(0,len(expected)-256)))
    rows=[('normal','/documents/','probe.tns',True),
        ('temporary_253','/documents/','a'*230,True),
        ('temporary_254','/documents/','a'*231,False),
        ('temporary_255','/documents/','a'*232,False),
        ('journal_253','/documents/'+'d'*224,'x',True),
        ('journal_254','/documents/'+'d'*225,'x',False),
        ('journal_255','/documents/'+'d'*226,'x',False),
        ('reserved_temp','/documents/','user.pn34tmp.tns',False),
        ('reserved_backup','/documents/','/documents/user.pn34bak.tns',False),
        ('reserved_intent','/documents/','.pn34-save.intent',False),
        ('reserved_utf8','/documents/','\u4e2d\u6587.pn34tmp.tns',False),
        ('suffix_inside_name','/documents/','user.pn34tmp.tns.copy',True),
        ('intent_inside_name','/documents/','prefix.pn34-save.intent',True)]
    cases=[]
    before_calls=default_calls
    for label,cwd,name,accepted in rows:
        args=[HOST+0x1000,HOST+0x1400,HOST+0x1800]
        for address,value in zip(args,['/documents/',cwd,name]):u.mem_write(address,value.encode()+b'\0')
        rc=call(symbols['pnsp_resolve_paths'],[OUT,*args])
        check((rc==0)==accepted,'save path admission: '+label)
        paths=[bytes(u.mem_read(OUT+i*256,256)).split(b'\0')[0].decode() for i in range(6)]
        if accepted:
            check(paths[4]==paths[2]+'.pn34tmp.tns' and paths[5]==paths[3]+'/.pn34-save.intent',
                  'exact temporary and intent names')
            check(max(len(x.encode()) for x in paths[2:])<=253,'admitted native path exceeds buffer')
        cases.append(dict(case=label,accepted=accepted,status=rc,paths=paths))
    check(default_calls==before_calls==3,'resolver invoked an original OS service')
    sources=[ROOT/'src/save_service/cm24_save_publish.c',ROOT/'src/save_service/pn_save_replace.c',
             *sorted((ROOT/'src/save_service').glob('*.h')),*sorted((ROOT/'src/lifecycle').glob('*.h'))]
    report=dict(schema='si34-save-path-boundary-component/1',passed=True,compiler=pin(compiler),
        command=command,elf=pin(elf_path),raw=pin(a.raw),tool=pin(__file__),sources=[pin(x) for x in sources],
        original_converter=hex(0x10493a78),original_getter_wrapper=hex(0x104952e4),
        default_drive_service_stub=hex(0x10496bd8),default_drive_return=0,
        native_rename_buffer_offsets=[4,260],native_rename_buffer_bytes=256,
        original_converter_cases=conversions,compiled_resolver_cases=cases,
        native_file_operations_executed=False,ordinary_UI_executed=False,
        whole_system_acceptance=False,physical_execution=False)
    (out/'RESULT.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(passed=True,converter_cases=len(conversions),resolver_cases=len(cases),
        whole_system_acceptance=False)))

if __name__=='__main__':main()
