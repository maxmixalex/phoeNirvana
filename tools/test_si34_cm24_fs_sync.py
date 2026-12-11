#!/usr/bin/env python3
"""Run compiled sync adapter and original CM24 dispatch against RAM fixtures.

The source RAM is an ordinary-Launcher snapshot. Mutex waits/releases and the
volume-commit boundary are explicit mocks: this cannot prove durability or
whole-OS scheduling. It checks original lookups, guards and error propagation.
"""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import sys
from elftools.elf.elffile import ELFFile
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_ARM,UC_HOOK_CODE
from unicorn.arm_const import UC_CPU_ARM_926,UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3,UC_ARM_REG_PC,UC_ARM_REG_LR,UC_ARM_REG_SP,UC_ARM_REG_CPSR
from si34_cm24_return import pin,check
sys.path.insert(0,str(Path(__file__).resolve().parent/'si34_launcher_handoff'))
from read_stock_vfs import read_ram

BASE=0x10000000;CODE=0x116c4000;RECEIPT=0x11ff0000;STOP=0x20000000
REGS=(UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3)
NATIVE=((0x10429b58,0x10429b90),(0x1049aed8,0x1049af04),(0x1049abe8,0x1049ac78),
        (0x104e9240,0x104e9290),(0x104e9400,0x104e96a8),(0x104e9a00,0x104e9a74),
        (0x104cfa5c,0x104cfae0))

class Machine:
    def __init__(self,ram,elf,**options):
        self.u=Uc(UC_ARCH_ARM,UC_MODE_ARM);self.u.ctl_set_cpu_model(UC_CPU_ARM_926)
        self.u.mem_map(BASE,32<<20);self.u.mem_write(BASE,ram);self.u.mem_map(STOP,4096)
        self.events=[];self.options=options;self.done=False
        with elf.open('rb') as stream:
            e=ELFFile(stream)
            self.entry=next(s['st_value'] for s in e.get_section_by_name('.symtab').iter_symbols() if s.name=='pnfs_cm24_sync')
            for segment in e.iter_segments():
                if segment['p_type']=='PT_LOAD' and segment['p_memsz']:
                    check(CODE<=segment['p_vaddr']<segment['p_vaddr']+segment['p_memsz']<=CODE+4096,'fixture ELF extent')
                    self.u.mem_write(segment['p_vaddr'],segment.data()+bytes(segment['p_memsz']-segment['p_filesz']))
        self.mount=0x114cc7d8;self.drive=self.word(0x11415f24)
        self.list_mutex=self.word(self.word(0x104e9264))
        # A stopped idle snapshot has no current task. Supply an explicit
        # task-context fixture; the native getter still checks its TASK magic.
        self.put(self.word(0x10429b88),0 if options.get('no_task') else 0x11ff8000)
        self.put(0x11ff800c,0x5441534b)
        if options.get('refs') is not None:self.put(self.mount+16,options['refs'])
        if options.get('driver'):self.put(self.word(self.mount)+8,0)
        if options.get('drive_refs') is not None:self.put(self.drive+0x220,options['drive_refs'])
        self.u.hook_add(UC_HOOK_CODE,self.hook)
    def word(self,a):return struct.unpack('<I',self.u.mem_read(a,4))[0]
    def put(self,a,v):self.u.mem_write(a,struct.pack('<I',v))
    def ret(self,value):self.u.reg_write(UC_ARM_REG_R0,value&0xffffffff);self.u.reg_write(UC_ARM_REG_PC,self.u.reg_read(UC_ARM_REG_LR))
    def hook(self,u,pc,size,user):
        if pc==STOP:self.done=True;u.emu_stop();return
        args=[u.reg_read(r) for r in REGS]
        mocks={0x103a7aac:('VFS_obtain',self.options.get('vfs_lock',0)),
            0x103a7964:('VFS_release',self.options.get('vfs_release',0)),
            0x104e8eb0:('REL_mutex_obtain',self.options.get('mutex',1)),
            0x104e90d8:('REL_mutex_release',self.options.get('list_release',1) if args[0]==self.list_mutex else self.options.get('mutex_release',1)),
            0x104d2344:('volume_commit',self.options.get('commit',0))}
        if pc in mocks:
            name,result=mocks[pc];self.events.append(dict(name=name,args=args));self.ret(result);return
        check(CODE<=pc<CODE+4096 or any(lo<=pc<hi for lo,hi in NATIVE),'unexpected native dependency '+hex(pc))
    def call(self):
        self.u.reg_write(UC_ARM_REG_CPSR,self.options.get('cpsr',0x13));self.u.reg_write(UC_ARM_REG_SP,0x11fff000)
        self.u.reg_write(UC_ARM_REG_LR,STOP);self.u.reg_write(UC_ARM_REG_R0,RECEIPT)
        self.u.emu_start(self.entry,STOP+4,count=100000);check(self.done,'bounded call did not return')
        fields=struct.unpack('<5I8i2I',self.u.mem_read(RECEIPT,60))
        return dict(zip(('task','mount','drive','volume','handle','lock_status','list_lock','drive_lock','list_release','commit_status','drive_release',
            'vfs_release','result','commit_called','release_fault'),fields))

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('snapshot','summary','compiler','output'):parser.add_argument('--'+name,type=Path,required=True)
    a=parser.parse_args();out=a.output.resolve();out.mkdir(parents=True,exist_ok=False)
    source=Path(__file__).resolve().parents[1]/'src/lifecycle/cm24_fs_sync.c'
    linker=out/'fixture.ld';linker.write_text('ENTRY(pnfs_cm24_sync)\nSECTIONS { . = 0x116c4000; .text : { *(.text*) *(.rodata*) } /DISCARD/ : { *(.comment*) *(.note*) *(.ARM.exidx*) *(.ARM.extab*) } }\n')
    elf=out/'sync.elf';command=[str(a.compiler),'-Os','-mcpu=arm926ej-s','-marm','-ffreestanding','-fno-builtin',
        '-fno-unwind-tables','-fno-asynchronous-unwind-tables','-nostdlib','-Wl,--build-id=none','-Wl,-T,'+str(linker),str(source),'-o',str(elf)]
    build=subprocess.run(command,text=True,capture_output=True)
    (out/'build.log').write_text(build.stdout+build.stderr);build.check_returncode()
    inputs=[pin(p)for p in (a.snapshot,a.summary,source,source.with_suffix('.h'))]
    ram,_=read_ram(a.snapshot,json.loads(a.summary.read_text()));cases=[]
    for name,options,result,committed in [('success',{},0,1),('idle_no_task',{'no_task':True},-5501,0),('irq_masked',{'cpsr':0x93},-5501,0),
        ('IRQ_context',{'cpsr':0x12},-5501,0),('VFS_lock_error',{'vfs_lock':-51},-5502,0),
        ('mount_refs',{'refs':2},-5503,0),('wrong_driver',{'driver':True},-5504,0),
        ('drive_lock_error',{'mutex':0},-5505,0),('drive_refs',{'drive_refs':2},-5506,0),
        ('commit_error',{'commit':4},-5507,1),('release_error',{'mutex_release':0},-5508,1),
        ('list_release_error',{'list_release':0},-5508,0),
        ('VFS_release_error',{'vfs_release':-51},-5509,1),
        ('commit_and_release_error',{'commit':4,'mutex_release':0,'vfs_release':-51},-5507,1)]:
        machine=Machine(ram,elf,**options);receipt=machine.call()
        check(receipt['result']==result and receipt['commit_called']==committed,name+' '+str(receipt))
        check(sum(e['name']=='volume_commit' for e in machine.events)==committed,'commit dispatch count')
        if committed:check(next(e for e in machine.events if e['name']=='volume_commit')['args'][0]==receipt['volume'],'wrong volume')
        if 'release' in name:check(receipt['release_fault']==1,'release error lost')
        cases.append(dict(name=name,receipt=receipt,events=machine.events,passed=True))
    check(inputs==[pin(p)for p in (a.snapshot,a.summary,source,source.with_suffix('.h'))],'source mutated')
    report=dict(schema='si34-CM24-namespace-sync-ARM-fixtures/1',passed=True,inputs=inputs,elf=pin(elf),
        command=command,cases=cases,original_dispatch_code_executed=True,
        mocks=['native current TASK context','VFS native semaphore wait/release','REL mutex wait/release','volume commit boundary'],
        whole_OS=False,media_persistence_proven=False,physical_execution=False,tool=pin(__file__))
    path=out/'RESULT.json';path.write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(result=pin(path),cases=len(cases),passed=True)))

if __name__=='__main__':main()
