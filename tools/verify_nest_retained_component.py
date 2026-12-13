#!/usr/bin/env python3
"""Execute retained Nest metadata on ARM; no device, media, or OS entry.

The source record comes from an actual decoder checkpoint. The installer is
either compiled from pinned project sources or taken from the final decoder
ELF. The validator executes from the exact Nest module. This is a component
proof, never ordinary startup qualification. Original snapshots stay read-only.
"""
import argparse,gzip,hashlib,io,json,shutil,struct,subprocess,zlib
from pathlib import Path
from elftools.elf.elffile import ELFFile
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_ARM,UC_HOOK_CODE
import unicorn.arm_const as arm
from build_si34_nest import load_module as load_nest
from build_si34_boot_recovery import load_module as load_boot
from review_si34_cm_power_functional import observe,cpu_matches_metadata,MISC
from read_si34_power_endpoint import MISC_BYTES
from si34_usb_cable_profile import pin

ROOT=Path(__file__).resolve().parents[1]
TARGET,SOURCE,STACK,STOP=0x116d3dc0,0x30001000,0x3000f000,0x31000000

def image(path):
    elf=ELFFile(io.BytesIO(Path(path).read_bytes()))
    assert elf.elfclass==32 and elf.little_endian and elf['e_machine']=='EM_ARM'
    symbols={s.name:s['st_value']for s in elf.get_section_by_name('.symtab').iter_symbols()if s.name}
    return elf,symbols

def source_record(sample,metadata,launcher):
    build=json.loads(launcher.read_text());context=build['sram']['boot_context_address']
    assert context==0xa400f800 and build['sram']['boot_context_bytes']==0x700
    state=observe(sample,dict(zip(MISC,MISC_BYTES)))
    cpu_matches_metadata(state,json.loads(metadata.read_text()))
    with gzip.open(sample,'rb')as f:
        f.read(1064);controller=f.read(4232);f.read(16)
        f.seek(sum(controller[49:2097])*0x21000+208+4,1);memory=f.tell()
        f.seek(memory+0x80000+(32<<20)+context-0xa4000000+0x4e0);source=f.read(544)
        f.seek(memory+(65<<20)+12+48+102);fastboot=f.read(4096)
    assert hashlib.sha256(fastboot).hexdigest()==state['misc_SHA256']['fastboot']
    words=struct.unpack('<16I',fastboot[0xf00:0xf40])
    assert words[:2]==(0x54534e50,0x400001) and words[4:6]==tuple(build['stage_build_tag_words'])
    assert words[6]in range(20,31) and not words[7]
    assert zlib.crc32(fastboot[0xf00:0xf38])==words[14] and words[15]==((~words[14])|1)&0xffffffff
    version=build.get('nest_handoff',{}).get('authority',{}).get('authority_version',1)
    assert version in (1,2) and struct.unpack_from('<6I',source)==(0x524e4e50,version,544,0x700,0x102dc6b0,1)
    return source,dict(snapshot=state['snapshot'],metadata=pin(metadata),launcher=pin(launcher),
        source_sha256=hashlib.sha256(source).hexdigest(),stage=words[6],source_address=context+0x4e0)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('sample','metadata','launcher','nest','boot','compiler','output'):p.add_argument('--'+n,type=Path,required=True)
    p.add_argument('--decoder-elf',type=Path)
    a=p.parse_args();out=a.output.resolve();out.mkdir(exist_ok=False)
    nm,_,_=load_nest(a.nest);bm,_,_=load_boot(a.boot)
    assert bm['nest_module']==pin(a.nest) and bm['retained_handoff']['address']==TARGET
    source,provenance=source_record(a.sample,a.metadata,a.launcher)
    sources=[]
    for rel in ('src/nest/pn_nest_retained.c','src/nest/pn_nest_retained.h',
                'src/nest/pn_nest_handoff.c','src/nest/pn_nest_handoff.h'):
        dest=out/Path(rel).name;shutil.copyfile(ROOT/rel,dest);sources.append(pin(dest))
    if a.decoder_elf:installer=a.decoder_elf
    else:
        ld=out/'installer.ld';ld.write_text('ENTRY(pnnest_retained_install)\nSECTIONS { . = 0xa4000000; .text : { *(.text*) *(.rodata*) } /DISCARD/ : { *(.ARM.exidx*) *(.ARM.extab*) *(.comment) } }\n')
        installer=out/'installer.elf'
        command=[str(a.compiler),'-Os','-mcpu=arm926ej-s','-marm','-ffreestanding','-fno-builtin',
            '-fno-stack-protector','-fno-pic','-fno-unwind-tables','-fno-asynchronous-unwind-tables',
            '-ffunction-sections','-fdata-sections','-Wall','-Wextra','-Werror','-nostdlib',
            '-Wl,--build-id=none','-Wl,--gc-sections','-Wl,-T,'+str(ld),
            str(out/'pn_nest_retained.c'),str(out/'pn_nest_handoff.c'),'-o',str(installer)]
        run=subprocess.run(command,capture_output=True,text=True)
        (out/'build.log').write_text(run.stdout+run.stderr);run.check_returncode()
    ie,ins=image(installer);ne,ns=image(nm['elf']['path']);be,bs=image(bm['elf']['path'])
    cases=[]
    variants=('capture_source_cleared','source_magic','source_crc','source_native_mode',
              'context_length','signature','epoch','target_length','preexisting_target',
              'overlap','rebind','retained_crc','retained_root','retained_epoch','expected_epoch','boot_receipt_clear')
    for case in variants:
        u=Uc(UC_ARCH_ARM,UC_MODE_ARM)
        for lo,n in ((0x10000000,0x2000000),(0xa4000000,0x20000),(0x30000000,0x10000),(STOP,4096)):u.mem_map(lo,n)
        for elf in (ie,ne,be):
            for seg in elf.iter_segments():
                if seg['p_type']=='PT_LOAD'and seg['p_memsz']:
                    u.mem_write(seg['p_vaddr'],seg.data()+bytes(seg['p_memsz']-seg['p_filesz']))
        u.mem_write(SOURCE,source);calls=[]
        def call(address,*args):
            u.reg_write(arm.UC_ARM_REG_CPSR,0xd3);u.reg_write(arm.UC_ARM_REG_SP,STACK);u.reg_write(arm.UC_ARM_REG_LR,STOP)
            for i in range(4):u.reg_write(getattr(arm,'UC_ARM_REG_R'+str(i)),args[i]if i<len(args)else 0)
            if len(args)>4:u.mem_write(STACK,struct.pack('<'+'I'*(len(args)-4),*args[4:]))
            for i in range(4,12):u.reg_write(getattr(arm,'UC_ARM_REG_R'+str(i)),0xabb00000+i)
            u.emu_start(address,STOP,count=10000000,timeout=20000000)
            assert u.reg_read(arm.UC_ARM_REG_PC)==STOP and u.reg_read(arm.UC_ARM_REG_SP)==STACK
            assert all(u.reg_read(getattr(arm,'UC_ARM_REG_R'+str(i)))==0xabb00000+i for i in range(4,12))
            value=u.reg_read(arm.UC_ARM_REG_R0);calls.append(value);return value
        args=[TARGET,576,SOURCE,0x700,0x102dc6b0,83]
        if case in ('source_magic','source_crc','source_native_mode'):
            at={'source_magic':0,'source_crc':24,'source_native_mode':20}[case]
            u.mem_write(SOURCE+at,bytes([u.mem_read(SOURCE+at,1)[0]^1]))
        if case=='context_length':args[3]=0x4e0
        if case=='signature':args[4]^=4
        if case=='epoch':args[5]=84
        if case=='target_length':args[1]=575
        if case=='preexisting_target':u.mem_write(TARGET+575,b'\x01')
        if case=='overlap':u.mem_write(TARGET+32,source);args[2]=TARGET+32
        before=bytes(u.mem_read(0x116d2000,8192));rc=call(ins['pnnest_retained_install'],*args)
        reject=case in variants[1:10]
        if reject:
            assert rc==(-6101)&0xffffffff and bytes(u.mem_read(0x116d2000,8192))==before
        else:
            assert rc==0 and bytes(u.mem_read(TARGET+32,544))==source
            after=bytes(u.mem_read(0x116d2000,8192));assert after[:TARGET-0x116d2000]==before[:TARGET-0x116d2000]
            assert call(ns['pnnest_retained_valid'],TARGET,83)==1
            if case=='rebind':
                assert call(ins['pnnest_retained_install'],*args)==(-6101)&0xffffffff
                assert bytes(u.mem_read(0x116d2000,8192))==after
            elif case=='capture_source_cleared':
                u.mem_write(SOURCE,bytes(544));u.mem_write(0x118005e0,bytes(544))
                assert call(ns['pnnest_retained_valid'],TARGET,83)==1
            elif case=='boot_receipt_clear':
                # Execute the actual Boot prologue and receipt zeroing only;
                # stop before its first original filesystem-init instruction.
                u.hook_add(UC_HOOK_CODE,lambda machine,address,size,unused:
                    machine.emu_stop()if address==0x10493b54 else None)
                u.reg_write(arm.UC_ARM_REG_SP,STACK);u.reg_write(arm.UC_ARM_REG_LR,STOP)
                u.reg_write(arm.UC_ARM_REG_R0,0)
                u.emu_start(bs['pnbr_cm24_startup'],STOP,count=1000000,timeout=20000000)
                assert u.reg_read(arm.UC_ARM_REG_PC)==0x10493b54
                assert bytes(u.mem_read(TARGET,576))==after[TARGET-0x116d2000:]
                assert struct.unpack('<I',u.mem_read(bs['pnbr_cm24'],4))[0]==0x52424e50
            else:
                if case!='expected_epoch':
                    at={'retained_crc':24,'retained_root':64,'retained_epoch':12}[case]
                    u.mem_write(TARGET+at,bytes([u.mem_read(TARGET+at,1)[0]^1]))
                assert call(ns['pnnest_retained_valid'],TARGET,84 if case=='expected_epoch'else 83)==0
        cases.append(dict(name=case,passed=True,ABI_preserved=True,results=calls))
    report=dict(schema='nest-retained-ARM-component/1',source_checkpoint=provenance,
        nest=pin(a.nest),boot=pin(a.boot),installer=pin(installer),final_decoder_supplied=bool(a.decoder_elf),
        source=sources,tool=pin(__file__),compiler=pin(a.compiler),cases=cases,passed=True,
        original_files_unchanged=pin(a.sample)==provenance['snapshot'],
        media_backend=False,OS_or_model_started=False,whole_system_qualified=False)
    assert report['original_files_unchanged'];path=out/'RESULT.json';path.write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(result=pin(path),cases=len(cases),passed=True)))

if __name__=='__main__':main()
