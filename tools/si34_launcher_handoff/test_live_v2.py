#!/usr/bin/env python3
"""Execute linked v2 ARM guards/rollback with explicit native-call fixtures.

Original kernel/VFS side effects are fixtures in these tests. The real linked
PIC C, page-table walker, context validation and I/F operations execute. A
separate original IRQ-control matrix executes the pinned original ARM bytes.
This is neither a whole-OS invocation nor a native storage durability proof.
"""
import argparse
import json
from pathlib import Path
import struct
from elftools.elf.elffile import ELFFile
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_ARM,UC_HOOK_CODE,UC_HOOK_MEM_INVALID
from unicorn.arm_const import (UC_CPU_ARM_926,UC_ARM_REG_R0,UC_ARM_REG_R1,
    UC_ARM_REG_R2,UC_ARM_REG_R3,UC_ARM_REG_PC,UC_ARM_REG_LR,UC_ARM_REG_SP,UC_ARM_REG_CPSR)
from read_stock_vfs import read_ram,pin,check,Memory,RAW_SHA

BASE=0x10000000;LOAD=0x11d00000;TASK=0x11d40000;CONTEXT=0x11d70000;STOP=0x11d7f000
STACK=0x1800f800;NEW_DRIVE=0x11d90000;NEW_MUTEX=0x11da0000
REGS=(UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3)
CTX_WORDS=24


class Machine:
    def __init__(self,ram,elf,options=None):
        self.options=options or {};self.events=[];self.fatal=None
        self.u=Uc(UC_ARCH_ARM,UC_MODE_ARM);self.u.ctl_set_cpu_model(UC_CPU_ARM_926)
        self.u.mem_map(BASE,32*1024*1024);self.u.mem_write(BASE,ram)
        self.u.mem_map(0x18000000,0x10000)
        self.u.mem_write(0x18000000,ram[0x1ec0000:0x1ed0000])
        with elf.open('rb')as f:
            e=ELFFile(f);self.symbols={s.name:LOAD+int(s['st_value'])for s in e.get_section_by_name('.symtab').iter_symbols()}
            for segment in e.iter_segments():
                if segment['p_type']=='PT_LOAD':self.u.mem_write(LOAD+int(segment['p_vaddr']),segment.data())
        self.word(0x10b89b34,TASK);self.word(0x10b89b3c,TASK)
        self.u.mem_write(TASK,bytes(0x100));self.word(TASK+12,0x5441534b)
        self.byte(TASK+0x1b,self.options.get('preemption',1))
        self.word(TASK+0x24,0x18000004);self.word(TASK+0x28,0x1800fff8)
        self.word(0x10b8a02c,0);self.word(0x10b8a030,0)
        self.old_drive=self.get(0x10b22ed0)
        self.old_mutex=self.get(self.old_drive)
        self.drive_copy=bytes(self.u.mem_read(self.old_drive,0x228))
        self.mutex_copy=bytes(self.u.mem_read(self.old_mutex,56))
        hooks=['pnl_live_cpu_read','pnl_live_preemption','pnl_live_unmount','pnl_live_mount',
               'pnl_live_uncertain','pn_stage_note','pn_stage_failure']
        for name in hooks:
            address=self.symbols[name];self.u.hook_add(UC_HOOK_CODE,self.hook,begin=address,end=address)
        self.u.hook_add(UC_HOOK_CODE,self.hook,begin=STOP,end=STOP)
        self.u.hook_add(UC_HOOK_MEM_INVALID,self.invalid_memory)
    def invalid_memory(self,u,access,address,size,value,user):
        raise ValueError(f'ARM invalid access {access} address{address:x} size{size} PC{u.reg_read(UC_ARM_REG_PC):x} SP{u.reg_read(UC_ARM_REG_SP):x} options{self.options}')
    def word(self,a,v):self.u.mem_write(a,struct.pack('<I',v&0xffffffff))
    def half(self,a,v):self.u.mem_write(a,struct.pack('<H',v))
    def byte(self,a,v):self.u.mem_write(a,bytes((v,)))
    def get(self,a):return struct.unpack('<I',self.u.mem_read(a,4))[0]
    def ret(self,value=0):
        self.u.reg_write(UC_ARM_REG_R0,value&0xffffffff)
        self.u.reg_write(UC_ARM_REG_PC,self.u.reg_read(UC_ARM_REG_LR))
    def attached(self):
        self.word(0x10bbe2b4+12,1);self.word(0x10bbebc8+28,1)
        self.word(0x10bbe804+12,1);self.word(0x10bbe804+16,1);self.word(0x10bbe804+28,88)
        self.u.mem_write(NEW_DRIVE,self.drive_copy);self.u.mem_write(NEW_MUTEX,self.mutex_copy)
        self.word(NEW_DRIVE,NEW_MUTEX);self.word(0x10b22ed0,NEW_DRIVE)
    def detached(self):
        self.word(0x10bbe2b4+12,0);self.word(0x10bbebc8+28,0)
        self.word(0x10bbe804+12,0);self.word(0x10bbe804+16,0);self.word(0x10bbe804+28,0)
        self.word(0x10b22ed0,0)
        self.u.mem_write(self.old_drive,b'\xa5'*0x228);self.u.mem_write(self.old_mutex,b'\xa5'*56)
    def hook(self,u,pc,size,user):
        if pc==STOP:self.stopped=True;u.emu_stop();return
        name=next(n for n,a in self.symbols.items()if a==pc and n in (
            'pnl_live_cpu_read','pnl_live_preemption','pnl_live_unmount','pnl_live_mount',
            'pnl_live_uncertain','pn_stage_note','pn_stage_failure'))
        args=[u.reg_read(r)for r in REGS]
        if name=='pnl_live_cpu_read':
            values=[self.options.get('cpu_mode',u.reg_read(UC_ARM_REG_CPSR)),u.reg_read(UC_ARM_REG_SP),
                    self.options.get('control',0x5107f),self.options.get('ttbr',0x10afc000),self.options.get('dacr',3)]
            # GCC can see this void helper's exact clobbers in the same TU;
            # the real body leaves r0 pointing at the output structure.
            self.u.mem_write(args[0],struct.pack('<5I',*values));self.ret(args[0]);return
        self.events.append(dict(name=name,args=args,cpsr=u.reg_read(UC_ARM_REG_CPSR)))
        if name=='pnl_live_uncertain':self.fatal=dict(status=args[1],detail=args[2]);self.stopped=True;u.emu_stop();return
        if name=='pnl_live_preemption':
            old=10 if self.u.mem_read(TASK+0x1b,1)[0]else 8
            self.byte(TASK+0x1b,0 if args[0]==8 else 1)
            self.ret(self.options.get('preempt_return',old));return
        if name=='pnl_live_unmount':
            mode=self.options.get('unmount','success')
            if mode=='failure_intact':self.ret(-35);return
            if mode=='failure_lock':self.word(0x10bbe994+2*40+24,0);self.ret(-35);return
            if mode=='failure_volume':self.word(self.old_drive+8,0);self.ret(-35);return
            if mode=='success_attached':self.ret(0);return
            self.detached();self.ret(0);return
        if name=='pnl_live_mount':
            mode=self.options.get('remount','success')
            if mode=='failure':self.ret(-36);return
            self.attached()
            if mode=='bad_refs':self.word(NEW_DRIVE+0x220,2)
            if mode=='bad_lock':self.word(NEW_MUTEX+12,1)
            if mode=='new_table':self.word(0x10b22dc4,self.get(0x10b22dc4)+4)
            self.ret(0);return
        self.ret(0)
    def call(self,name,args,mask=0xc0):
        self.stopped=False;self.fatal=None
        self.u.reg_write(UC_ARM_REG_CPSR,0x60000013|mask)
        self.u.reg_write(UC_ARM_REG_SP,STACK);self.u.reg_write(UC_ARM_REG_LR,STOP)
        for r,v in zip(REGS,args):self.u.reg_write(r,v)
        self.u.emu_start(self.symbols.get(name,name if isinstance(name,int)else 0),STOP+4,count=3000000)
        check(self.stopped,'bounded ARM call did not return or reach explicit exceptional reset')
        return struct.unpack('<i',struct.pack('<I',self.u.reg_read(UC_ARM_REG_R0)))[0]
    def result(self,name,value):
        return dict(name=name,passed=True,return_value=value,fatal=self.fatal,events=self.events,
            context=list(struct.unpack('<24I',self.u.mem_read(CONTEXT,CTX_WORDS*4))),
            final_IF=self.u.reg_read(UC_ARM_REG_CPSR)&0xc0,
            final_preemption=self.u.mem_read(TASK+0x1b,1)[0])


def run(ram,elf,raw):
    results=[]
    # Exact original IRQ implementation returns only old-mask boolean. The v2
    # routine intentionally preserves all four old I/F states instead.
    for old in (0,0x40,0x80,0xc0):
        for target in (0,0x40,0x80,0xc0):
            m=Machine(ram,elf)
            original=0x102dd578
            check(bytes(m.u.mem_read(original,36))==raw[original-BASE:original-BASE+36],'IRQ source mismatch')
            r=m.call(original,[target],old)
            check(r==(-1 if old else 0) and m.u.reg_read(UC_ARM_REG_CPSR)&0xc0==target,'original IRQ ABI')
            r=m.call('pnl_live_interrupts',[target],old)
            check(r==old and m.u.reg_read(UC_ARM_REG_CPSR)&0xc0==target,'exact I/F preservation')
            results.append(dict(name=f'IRQ_original_bool_vs_exact_{old:02x}_{target:02x}',passed=True))
    cases=[
        ('unknown_control',{'control':0x5107e},None,-5302),
        ('unknown_TTBR',{'ttbr':0x10b00000},None,-5302),
        ('unknown_domain',{'dacr':0xffffffff},None,-5302),
        ('non_SVC_context',{'cpu_mode':0x1f},None,-5302),
        ('missing_task',{},lambda m:m.word(0x10b89b34,0),-5305),
        ('different_execute',{},lambda m:m.word(0x10b89b3c,TASK+256),-5305),
        ('bad_task_magic',{},lambda m:m.word(TASK+12,0),-5305),
        ('suspended_task',{},lambda m:m.byte(TASK+0x18,1),-5305),
        ('non_suspendable_context',{},lambda m:m.byte(TASK+0x5a,1),-5305),
        ('task_in_protection',{},lambda m:m.word(TASK+0x38,0x10b8a02c),-5305),
        ('global_protection_owned',{},lambda m:m.word(0x10b8a02c,TASK),-5305),
        ('stack_low_too_close',{},lambda m:m.word(TASK+0x24,STACK-4096),-5306),
        ('stack_largepage_absent',{},lambda m:m.word(0x10b0b000,0),-5306),
        ('low_identity_changed',{},lambda m:m.word(0x10afc000+0x110*4,0),-5304),
        ('critical_instruction_changed',{},lambda m:m.word(0x1036c0b8,0),-5303),
        ('mount_extra_reference',{},lambda m:m.word(0x10bbe804+16,2),-5308),
        ('driver_extra_reference',{},lambda m:m.word(0x10bbe2b4+12,2),-5308),
        ('device_extra_reference',{},lambda m:m.word(0x10bbebc8+28,2),-5308),
        ('drive_extra_reference',{},lambda m:m.word(m.old_drive+0x220,2),-5308),
        ('active_VFS_descriptor',{},lambda m:m.word(0x10bbead8+8,1),-5309),
        ('active_REL_handle',{},lambda m:m.word(m.get(m.get(0x10b22dc4)+4)+0x35c,1),-5309),
        ('REL_table_capacity_excess',{},lambda m:m.half(m.get(0x10b22dc4)+8,257),-5309),
        ('REL_entries_overflow',{},lambda m:m.word(m.get(0x10b22dc4)+4,0xfffffff0),-5309),
        ('registered_unmount_changed',{},lambda m:m.word(0x10bbe2b4+0x1c,0),-5303),
        ('REL_custom_mutex_held',{},lambda m:m.word(m.old_mutex+12,1),-5310),
        ('REL_table_mutex_waiter',{},lambda m:m.word(m.get(m.get(0x10b22dc4))+16+32,1),-5310),
    ]
    for i in range(8):cases.append((f'VFS_semaphore_{i}_unavailable',{},lambda m,i=i:m.word(0x10bbe994+40*i+24,0),-5310))
    for name,options,change,expected in cases:
        m=Machine(ram,elf,options)
        if change:change(m)
        try:r=m.call('pnl_live_begin',[CONTEXT],0x40)
        except Exception as error:
            raise ValueError(f'{name}: PC{m.u.reg_read(UC_ARM_REG_PC):08x} SP{m.u.reg_read(UC_ARM_REG_SP):08x} events{m.events}')from error
        check(r==expected and m.fatal is None and not any(x['name']=='pnl_live_unmount'for x in m.events),
              f'{name}: result{r}, expected{expected}, fatal{m.fatal}')
        check(m.u.reg_read(UC_ARM_REG_CPSR)&0xc0==0x40,'refusal must restore exact entry I/F')
        results.append(m.result(name,r))
    for mask in (0,0x40,0x80,0xc0):
        for preempt in (0,1):
            m=Machine(ram,elf,dict(preemption=preempt));r=m.call('pnl_live_begin',[CONTEXT],mask)
            check(r==0 and m.fatal is None and m.get(CONTEXT+5*4)==4,'successful fixture detach')
            check(m.u.reg_read(UC_ARM_REG_CPSR)&0xc0==0xc0,'detached must have I/F masked')
            m.call('pnl_live_restore',[CONTEXT],0xc0)
            check(m.fatal is None and m.get(CONTEXT+5*4)==6,'successful normal remount fixture')
            check(m.u.reg_read(UC_ARM_REG_CPSR)&0xc0==mask and m.u.mem_read(TASK+0x1b,1)[0]==preempt,'restoration differs')
            check(m.get(0x10b22ed0)==NEW_DRIVE,'new normal drive must be admitted, old freed pointer not reused')
            results.append(m.result(f'detach_remount_new_drive_IF{mask:02x}_preempt{preempt}',0))
    for mode,fatal in (('failure_intact',False),('failure_lock',True),('failure_volume',True),('success_attached',True)):
        m=Machine(ram,elf,dict(unmount=mode));r=m.call('pnl_live_begin',[CONTEXT],0x80)
        check(bool(m.fatal)==fatal,'wrong unmount failure ownership behavior '+mode)
        check(not any(x['name']=='pnl_live_mount'for x in m.events),'uncertain unmount must never guess remount')
        if not fatal:check(r==-5312 and m.u.reg_read(UC_ARM_REG_CPSR)&0xc0==0x80,'intact unmount failure restore')
        results.append(m.result('unmount_'+mode,r))
    for mode in ('failure','bad_refs','bad_lock','new_table'):
        m=Machine(ram,elf,dict(remount=mode));check(m.call('pnl_live_begin',[CONTEXT])==0,'setup detach')
        r=m.call('pnl_live_restore',[CONTEXT]);check(m.fatal is not None,'bad remount must not return to stock UI')
        check(sum(e['name']=='pnl_live_mount'for e in m.events)==1,'no speculative remount retries')
        results.append(m.result('remount_'+mode,r))
    return results


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('build','stock-result','raw','output'):p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args();b=json.loads(a.build.read_text());parent=json.loads(a.stock_result.read_text())
    elf=Path(next(x['path']for x in b['artifacts']if x['path'].endswith('/launcher.elf')))
    inputs=[pin(a.build),pin(elf),pin(a.stock_result),pin(parent['paired_state']['snapshot']['path']),pin(a.raw)]
    check(inputs[-1]['sha256']==RAW_SHA,'wrong original3.1 image')
    ram,fmt=read_ram(inputs[3]['path'],parent['summary']);results=run(ram,elf,a.raw.read_bytes())
    check(inputs==[pin(a.build),pin(elf),pin(a.stock_result),pin(inputs[3]['path']),pin(a.raw)],'input changed')
    report=dict(schema='si34-live-VFS-v2-ARM-boundary-tests/1',inputs=inputs,tests=results,passed=len(results),
        production_ELF_executed=True,original_IRQ_function_executed=True,
        fixtures=['synthetic valid TCB in real stopped snapshot memory','CP15 snapshot boundary supplies pinned profile',
                  'normal preemption/unmount/remount effects are explicit fixtures','stage MMIO and exceptional reset are observed boundaries'],
        actual_original_unmount_executed=False,whole_OS=False,physical_execution=False,
        media_read_or_written=False,tool=pin(Path(__file__)))
    a.output.parent.mkdir(parents=True,exist_ok=True)
    with a.output.open('x')as f:f.write(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(passed=len(results),report=pin(a.output),whole_OS=False)))


if __name__=='__main__':main()
