#!/usr/bin/env python3
"""Compiled ARM battery adapter and original driver with explicit ADC MMIO fixture.

The actual generated ADC C handles conversion/result/mask/W1C. Only two PMU
gate words and ASIC identity are fixtures; this is not whole-system execution.
Normal voltage cases execute original native semaphore and command code.
"""
import argparse,ctypes,hashlib,io,json,os,struct,subprocess
from pathlib import Path
from elftools.elf.elffile import ELFFile
import unicorn as un
from unicorn import arm_const as ar
from read_si34_power_endpoint_v2 import read_endpoint,checked
from si34_lifecycle_stock import pin
ROOT=Path(__file__).resolve().parents[1]
BASE=0x10000000;CALLER=0x20000000;STACK=0x24000000;STOP=0x25000000


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('run','runtime','model','compiler','output'):p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False)
    ram,sram,provenance=read_endpoint(a.run);runtime=json.loads(a.runtime.read_text())
    original=checked(runtime['model_image']).read_bytes();build=json.loads((a.model/'build.json').read_text())
    for row in build['compiled_inputs']:checked(row)
    src=ROOT/'src/power/cm24_native_battery.c';header=src.with_suffix('.h')
    fixture=ROOT/'tests/cm24_battery_adc_fixture.c';core=a.model/'core-usb-pmu-pl022-v2'
    lib=a.output/'adc-fixture.so';elfpath=a.output/'battery.elf';ld=a.output/'battery.ld'
    ld.write_text('SECTIONS { . = 0x20000000; .text : { *(.text*) *(.rodata*) } .data : { *(.data*) } .bss (NOLOAD) : { *(.bss*) *(COMMON) } /DISCARD/ : { *(.comment*) *(.ARM.attributes*) *(.ARM.exidx*) } }\n')
    commands=[['cc','-shared','-fPIC','-O2','-DNO_TRANSLATION','-fvisibility=hidden',
        '-ffunction-sections','-fdata-sections','-I',str(core),'-I',str(a.model),
        str(fixture),str(core/'misc.c'),'-Wl,--gc-sections','-o',str(lib)],
        [str(a.compiler),'-std=c11','-mcpu=arm926ej-s','-marm','-Os','-ffreestanding',
        '-fno-builtin','-fno-stack-protector','-fno-unwind-tables','-fno-asynchronous-unwind-tables',
        '-fno-tree-loop-distribute-patterns','-Wall','-Wextra','-Werror','-nostdlib',
        '-Wl,-T,'+str(ld)+',--entry=pnnest_cm24_power_poll,--build-id=none',str(src),'-o',str(elfpath)]]
    for i,cmd in enumerate(commands):
        r=subprocess.run(cmd,capture_output=True,text=True,timeout=60)
        (a.output/('build-'+str(i)+'.log')).write_text(r.stdout+r.stderr)
        assert r.returncode==0,r.stderr
    c=ctypes.CDLL(str(lib));u32=ctypes.c_uint32
    for n,args in [('test_adc_read',[u32]),('test_input',[u32]),('test_conversions',[]),('test_faults',[]),('test_pmu_read',[u32])]:
        fn=getattr(c,n);fn.argtypes=args;fn.restype=u32
    for n in ('test_adc_write','test_pmu_write','test_restore'):
        getattr(c,n).argtypes=[u32,u32];getattr(c,n).restype=None
    elf=ELFFile(io.BytesIO(elfpath.read_bytes()));symbols={s.name:s['st_value']for s in elf.get_section_by_name('.symtab').iter_symbols()}
    segments=[s for s in elf.iter_segments()if s['p_type']=='PT_LOAD'and s['p_memsz']]
    assert all(CALLER<=s['p_vaddr']<=s['p_vaddr']+s['p_memsz']<=CALLER+65536 for s in segments)
    image=bytearray(65536)
    for s in segments:image[s['p_vaddr']-CALLER:s['p_vaddr']-CALLER+len(s.data())]=s.data()
    inputs=[pin(x)for x in(a.run,a.runtime,src,header,fixture,a.model/'build.json')]
    rows=[];executed=set();regs=[getattr(ar,'UC_ARM_REG_R'+str(i))for i in range(13)]
    cases=[('normal',930,0,1,10),('low',800,4,2,10),('critical',740,4,3,10),
        ('device-not-ready',930,4,0,0),('native-code-corrupt',930,4,0,0),
        ('voltage-semaphore-busy',930,4,4,0),('native-low-flag',930,4,2,10),
        ('native-critical-history',930,4,2,10),('invalid-conversion',930,4,0,1),
        ('voltage-release-failure',930,-6102,0,10)]
    for name,raw,expected,state,conversion_count in cases:
        m=un.Uc(un.UC_ARCH_ARM,un.UC_MODE_ARM);m.ctl_set_cpu_model(ar.UC_CPU_ARM_926)
        for at,n in [(BASE,len(ram)),(CALLER,65536),(STACK,65536),(STOP,4096),(0x900a0000,4096)]:m.mem_map(at,n)
        m.mem_write(BASE,ram);m.mem_write(CALLER,bytes(image));m.mem_write(0x900a0000,struct.pack('<I',0x10000101))
        if name=='device-not-ready':m.mem_write(0x10c5841c,struct.pack('<I',0))
        if name=='native-code-corrupt':m.mem_write(0x114fa9cc,struct.pack('<I',0))
        if name=='voltage-semaphore-busy':m.mem_write(0x113f7080,struct.pack('<I',0))
        if name=='native-low-flag':m.mem_write(0x113f6d6c,b'\x01')
        if name=='native-critical-history':m.mem_write(0x113f6d98,b'\x06')
        pmu=provenance['state']['pmu_words'];c.test_restore(pmu[2],pmu[3]);assert c.test_input(raw)
        before=c.test_conversions();mmio=[];errors=[]
        def read_adc(u,offset,size,_):
            assert size==4;v=c.test_adc_read(0xc4000000+offset)
            if name=='invalid-conversion'and offset==0x110:v=1024
            mmio.append(['read',0xc4000000+offset,v]);return v
        def write_adc(u,offset,size,value,_):
            assert size==4;c.test_adc_write(0xc4000000+offset,value);mmio.append(['write',0xc4000000+offset,value])
        def read_pmu(u,offset,size,_):assert size==4;return c.test_pmu_read(0x900b0000+offset)
        def write_pmu(u,offset,size,value,_):assert size==4;c.test_pmu_write(0x900b0000+offset,value)
        m.mmio_map(0xc4000000,4096,read_adc,None,write_adc,None)
        m.mmio_map(0x900b0000,4096,read_pmu,None,write_pmu,None)
        def code(u,pc,n,_):
            expected_bytes=bytes(image[pc-CALLER:pc-CALLER+n])if CALLER<=pc<pc+n<=CALLER+len(image)else original[pc-BASE:pc-BASE+n]if BASE<=pc<pc+n<=BASE+len(original)else None
            if expected_bytes is None or bytes(u.mem_read(pc,n))!=expected_bytes:
                errors.append(dict(pc=pc,reason='native instruction identity'));u.emu_stop()
            executed.add(pc)
            if name=='voltage-release-failure'and pc==0x103a7964:
                # Explicit failure-only boundary fixture. Normal cases use
                # the original release instructions and actual semaphore.
                u.reg_write(ar.UC_ARM_REG_R0,0xffffffff)
                u.reg_write(ar.UC_ARM_REG_PC,u.reg_read(ar.UC_ARM_REG_LR))
        m.hook_add(un.UC_HOOK_CODE,code)
        sp=STACK+0xff00;m.reg_write(ar.UC_ARM_REG_SP,sp);m.reg_write(ar.UC_ARM_REG_LR,STOP);m.reg_write(ar.UC_ARM_REG_CPSR,0x13)
        preserved=list(range(0xacc00004,0xacc0000c))
        for reg,value in zip(regs[4:12],preserved):m.reg_write(reg,value)
        m.emu_start(symbols['pnnest_cm24_power_poll'],STOP,count=3000000,timeout=15000000)
        ret=m.reg_read(regs[0]);ret=ret if ret<0x80000000 else ret-0x100000000
        words=struct.unpack('<6I3i',m.mem_read(symbols['pncm_power_last'],36))
        row=dict(case=name,raw=raw,returncode=ret,receipt=words,ADC_C_conversions=c.test_conversions()-before,MMIO_accesses=len(mmio),errors=errors)
        rows.append(row);(a.output/'PARTIAL.json').write_text(json.dumps(rows,indent=2)+'\n')
        assert not errors and not c.test_faults()and m.reg_read(ar.UC_ARM_REG_PC)==STOP,row
        assert ret==expected and words[1]==state and row['ADC_C_conversions']==conversion_count,row
        assert m.reg_read(ar.UC_ARM_REG_SP)==sp and [m.reg_read(x)for x in regs[4:12]]==preserved
        assert c.test_pmu_read(0x900b0018)==pmu[2]and c.test_pmu_read(0x900b0020)==pmu[3]
    assert inputs==[pin(x['path'])for x in inputs]
    report=dict(schema='si34-cm24-battery-native-component/1',passed=True,inputs=inputs,
        endpoint=provenance,tool=pin(__file__),compiled_adapter=pin(elfpath),ADC_fixture=pin(lib),
        commands=commands,cases=rows,executed_instruction_addresses=sorted(executed),
        actual_native_driver_and_semaphore_ARM=True,actual_generated_ADC_C=True,
        PMU_gate_words_and_ASIC_are_explicit_MMIO_fixtures=True,synthetic_caller_stack=STACK,
        ADC_component_begins_from_original_model_reset=True,
        negative_controls_use_isolated_RAM_or_MMIO_fault_fixtures=True,
        native_service_replacements={'voltage-release-failure':'explicit failing release boundary only'},
        whole_system_qualified=False,ordinary_Nest_qualified=False,physical_execution=False,
        original_inputs_unchanged=True)
    (a.output/'RESULT.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(dict(passed=True,cases=len(rows))))


if __name__=='__main__':main()
