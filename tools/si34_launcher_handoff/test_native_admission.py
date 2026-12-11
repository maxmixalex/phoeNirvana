#!/usr/bin/env python3
"""Run original3.1 ARM admission branches with explicit kernel/media fixtures.

This is not a live-OS ownership or persistence test. Kernel protection, waits,
drive lookup and lower media commit are intercepted and recorded. Original VFS
unmount, REL unmount/count/commit-dispatch and preemption instructions execute.
"""
import argparse
import json
from pathlib import Path
import struct

from read_stock_vfs import RAW_SHA,BASE,pin,check
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_ARM,UC_HOOK_CODE
from unicorn.arm_const import (UC_CPU_ARM_926,UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,
    UC_ARM_REG_R3,UC_ARM_REG_PC,UC_ARM_REG_LR,UC_ARM_REG_SP,UC_ARM_REG_CPSR)

REGS=(UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3)
TASK=0x11e00000;MOUNT=0x11e01000;REGISTRY=0x11e02000;DEVICE=0x11e03000
DRIVE=0x11e04000;TABLE=0x11e05000;ENTRIES=0x11e06000;OPS=0x11e08000
NAME=0x11e09000;VOLUME=0x11e0a000;STACK=0x11fff000;STOP=0x20000000
SEMAPHORE=0x11e0c000;SUSPEND_CHECK=0x103b8b70;CHECKED_OBTAIN=0x103b8878
PREEMPT=0x10271dd4;UNMOUNT=0x1036c0b8;COUNT=0x1039ab6c;DRIVE_UNMOUNT=0x103b3028
RANGES=((PREEMPT,0x10271e84),(UNMOUNT,0x1036c20c),(0x10395004,0x103950d0),
        (COUNT,0x1039ac5c),(DRIVE_UNMOUNT,0x103b3160),(0x10399f98,0x1039a01c),
        (SUSPEND_CHECK,0x103b8bb0),(CHECKED_OBTAIN,0x103b88dc))


class Machine:
    def __init__(self,raw,**options):
        self.u=Uc(UC_ARCH_ARM,UC_MODE_ARM);self.u.ctl_set_cpu_model(UC_CPU_ARM_926)
        self.u.mem_map(BASE,32*1024*1024);self.u.mem_write(BASE,raw);self.u.mem_map(STOP,4096)
        self.options=options;self.events=[];self.done=False;self.executed=0
        self.raw32=lambda a:struct.unpack_from('<I',raw,a-BASE)[0]
        self.word(MOUNT,OPS);self.word(MOUNT+4,REGISTRY);self.word(MOUNT+8,DEVICE)
        self.word(MOUNT+12,1);self.word(MOUNT+16,options.get('mount_refs',1));self.half(MOUNT+22,1);self.word(MOUNT+28,77)
        self.word(OPS+8,0x10395004);self.word(REGISTRY+12,1);self.word(DEVICE+28,1)
        self.word(DRIVE+8,VOLUME);self.half(DRIVE+12,options.get('drive_flags',0xfa7))
        self.half(DRIVE+0x21c,1);self.word(DRIVE+0x220,options.get('drive_refs',1))
        self.word(0x10b22dc4,TABLE);self.word(TABLE,0x11e0b000);self.word(TABLE+4,ENTRIES)
        entries=options.get('handles',[]);self.half(TABLE+8,len(entries))
        for i,(drive,used)in enumerate(entries):self.half(ENTRIES+i*0x368+0x358,drive);self.word(ENTRIES+i*0x368+0x35c,used)
        self.u.mem_write(NAME,options.get('name',b'A\0'))
        self.word(self.raw32(0x10271e74),0 if options.get('no_current_task') else TASK)
        self.word(TASK+12,options.get('task_magic',0x5441534b))
        self.u.mem_write(TASK+0x5a,bytes((options.get('suspend_context_byte',0),)))
        self.word(SEMAPHORE+12,options.get('semaphore_magic',0x53454d41))
        self.word(self.raw32(0x10271e78),TASK if options.get('executing_current',True) else TASK+0x100)
        self.word(self.raw32(0x10271e7c),options.get('highest_ready_priority',3))
        self.word(self.raw32(0x10271e80)+12,TASK+0x200)
        self.u.mem_write(TASK+0x1a,bytes((options.get('priority',5),options.get('preemption',1))))
        self.u.hook_add(UC_HOOK_CODE,self.hook)
    def word(self,a,v):self.u.mem_write(a,struct.pack('<I',v&0xffffffff))
    def half(self,a,v):self.u.mem_write(a,struct.pack('<H',v))
    def get(self,a):return struct.unpack('<I',self.u.mem_read(a,4))[0]
    def ret(self,v=0):self.u.reg_write(UC_ARM_REG_R0,v&0xffffffff);self.u.reg_write(UC_ARM_REG_PC,self.u.reg_read(UC_ARM_REG_LR))
    def hook(self,u,pc,size,user):
        self.executed+=1
        if pc==STOP:self.done=True;u.emu_stop();return
        args=[u.reg_read(r)for r in REGS]
        returns={
            0x102dd758:('kernel_task_stack_check',0),0x102dd990:('kernel_protect',0),
            0x102dd9f8:('kernel_unprotect',0),0x102dd984:('kernel_ready_selection',0),
            0x102dd898:('kernel_schedule',0),0x1036d858:('VFS_lock_wait',0),
            0x102719c4:('native_semaphore_obtain_boundary',self.options.get('semaphore_result',0)),
            0x1036d844:('VFS_lock_release',0),0x1036d2a4:('VFS_mount_lookup',0 if self.options.get('missing_mount') else MOUNT),
            0x1039a38c:('REL_initialized_check',self.options.get('initialized_error',0)),
            0x1039a974:('REL_drive_registered',0 if self.options.get('missing_registered_drive') else 1),
            0x103b280c:('REL_drive_lookup_and_lock',0 if self.options.get('missing_drive') else DRIVE),
            0x1039a8ec:('REL_handle_table_lock',0 if self.options.get('handle_lock_failure') else 1),
            0x1039a930:('REL_handle_table_unlock',1),0x103b29c8:('REL_drive_unlock',1),
            0x1039c880:('original_volume_commit_boundary',self.options.get('commit_error',0)),
            0x1039c808:('original_volume_teardown_1',0),0x1039c4f0:('original_volume_teardown_2',0),
            0x103b2714:('REL_drive_detach',1),0x1036f444:('VFS_drive_cleanup',0),
            0x1026ebc8:('VFS_event_set',0),
        }
        if pc in returns:
            name,value=returns[pc];self.events.append(dict(pc=pc,name=name,args=args));self.ret(value);return
        check(any(lo<=pc<hi for lo,hi in RANGES),'unexpected original dependency at '+hex(pc))
    def call(self,entry,args):
        self.done=False;self.u.reg_write(UC_ARM_REG_CPSR,0x13);self.u.reg_write(UC_ARM_REG_SP,STACK)
        self.u.reg_write(UC_ARM_REG_LR,STOP)
        for reg,value in zip(REGS,args):self.u.reg_write(reg,value)
        self.u.emu_start(entry,STOP+4,count=100000)
        check(self.done,'bounded original call did not return')
        return struct.unpack('<i',struct.pack('<I',self.u.reg_read(UC_ARM_REG_R0)))[0]
    def names(self):return [e['name']for e in self.events]
    def result(self,name,value):
        return dict(name=name,passed=True,return_value=value,instructions=self.executed,events=self.events,
            final=dict(mount_refs=self.get(MOUNT+16),mount_flags=self.get(MOUNT+12),mount_cookie=self.get(MOUNT+28),
                drive_refs=self.get(DRIVE+0x220),volume=self.get(DRIVE+8),preemption=self.u.mem_read(TASK+0x1b,1)[0]))


def run(raw):
    results=[]
    for name,options,expected in (
        ('suspend_context_normal_preemptible',dict(preemption=1),0),
        ('suspend_context_normal_no_preemption',dict(preemption=0),0),
        ('suspend_context_no_task',dict(no_current_task=True),1),
        ('suspend_context_bad_task_magic',dict(task_magic=0),1),
        ('suspend_context_byte_nonzero',dict(suspend_context_byte=1),1)):
        m=Machine(raw,**options);value=m.call(SUSPEND_CHECK,[])
        check(value==expected and not m.events,'original suspend-context predicate')
        results.append(m.result(name,value))
    for name,options,pointer,suspend,expected,delegated in (
        ('checked_obtain_NULL',{},0,0xffffffff,-21,False),
        ('checked_obtain_bad_magic',dict(semaphore_magic=0),SEMAPHORE,0xffffffff,-21,False),
        ('checked_wait_preemptible',dict(preemption=1),SEMAPHORE,0xffffffff,0,True),
        ('checked_wait_nonpreemptible',dict(preemption=0),SEMAPHORE,0xffffffff,0,True),
        ('checked_wait_idle_rejected',dict(no_current_task=True),SEMAPHORE,0xffffffff,-24,False),
        ('checked_nowait_idle_delegates',dict(no_current_task=True),SEMAPHORE,0,0,True),
        ('checked_wait_context_byte_rejected',dict(suspend_context_byte=1),SEMAPHORE,0xffffffff,-24,False),
        ('checked_obtain_preserves_native_error',dict(semaphore_result=-51),SEMAPHORE,0,-51,True)):
        m=Machine(raw,**options);value=m.call(CHECKED_OBTAIN,[pointer,suspend])
        check(value==expected and m.names()==(['native_semaphore_obtain_boundary'] if delegated else []),
              'original checked semaphore admission')
        results.append(m.result(name,value))
    for initial in (0,1):
        m=Machine(raw,preemption=initial);value=m.call(PREEMPT,[8])
        check(value==(10 if initial else 8) and m.u.mem_read(TASK+0x1b,1)==b'\0','disable branch')
        check(m.names()==['kernel_task_stack_check','kernel_protect','kernel_unprotect'],'disable kernel ordering')
        results.append(m.result('disable_preemption_old_'+str(initial),value))
    for executing,priority,scheduled in ((False,5,False),(True,2,False),(True,5,True)):
        m=Machine(raw,preemption=0,executing_current=executing,priority=priority);value=m.call(PREEMPT,[10])
        check(value==8 and m.u.mem_read(TASK+0x1b,1)==b'\1','enable branch')
        check(('kernel_schedule'in m.names())==scheduled,'normal native rescheduling branch')
        results.append(m.result('restore_preemption_'+str(executing)+'_'+str(priority),value))
    m=Machine(raw,preemption=0);value=m.call(PREEMPT,[123])
    check(value==8 and m.u.mem_read(TASK+0x1b,1)==b'\1','native arbitrary argument behavior')
    results.append(m.result('native_non8_argument_is_enable_caller_must_validate',value))
    for name,options,argument in (
        ('null_name',{},0),('invalid_name',dict(name=b'AA\0'),NAME),
        ('invalid_letter',dict(name=b'!\0'),NAME),('missing_mount',dict(missing_mount=True),NAME),
        ('mount_refs_zero',dict(mount_refs=0),NAME),('mount_refs_two',dict(mount_refs=2),NAME),
        ('REL_not_initialized',dict(initialized_error=-7),NAME),
        ('REL_drive_not_registered',dict(missing_registered_drive=True),NAME),
        ('REL_drive_missing',dict(missing_drive=True),NAME),('REL_drive_refs_zero',dict(drive_refs=0),NAME),
        ('REL_active_handle_same_drive',dict(handles=[(1,1)]),NAME),
        ('REL_commit_failure',dict(commit_error=4),NAME)):
        m=Machine(raw,**options);value=m.call(UNMOUNT,[argument])
        check(value!=0,'must reject '+name)
        check(m.get(MOUNT+12)==1 and m.get(MOUNT+28)==77 and m.get(DRIVE+8)==VOLUME,'failure changed owner '+name)
        check('REL_drive_detach'not in m.names() and 'VFS_drive_cleanup'not in m.names(),'failure performed detach')
        check(('original_volume_commit_boundary'in m.names())==(name=='REL_commit_failure'),'unexpected commit '+name)
        results.append(m.result(name,value))
    for name,options in (('clean_unmount',{}),('lowercase_unmount',dict(name=b'a\0')),
                         ('other_drive_handle_does_not_block',dict(handles=[(2,1),(1,0)]))):
        m=Machine(raw,**options);value=m.call(UNMOUNT,[NAME])
        check(value==0 and m.get(MOUNT+12)==0 and m.get(MOUNT+16)==0 and m.get(MOUNT+28)==0,'successful VFS detach')
        check(m.get(DRIVE+8)==0 and m.get(DRIVE+0x220)==0,'successful REL detach')
        check(m.names().count('original_volume_commit_boundary')==1,'exact full-volume commit')
        check([(e['name'],e['args'][0])for e in m.events if e['name'].startswith('VFS_lock')]==
              [('VFS_lock_wait',2),('VFS_lock_wait',3),('VFS_lock_release',3),
               ('VFS_lock_wait',1),('VFS_lock_release',1),('VFS_lock_release',2)],'VFS lock nesting')
        results.append(m.result(name,value))
    m=Machine(raw,drive_refs=2);value=m.call(UNMOUNT,[NAME])
    check(value==0 and m.get(DRIVE+0x220)==1 and m.get(DRIVE+8)==VOLUME and
          'original_volume_commit_boundary'not in m.names(),'multiple REL reference branch')
    results.append(m.result('VFS_success_with_extra_REL_reference_is_NOT_full_handoff',value))
    m=Machine(raw,handles=[(1,1)],handle_lock_failure=True);value=m.call(COUNT,[TABLE,1])
    check(value==0 and m.names()==['REL_handle_table_lock'],'counter lock failure behavior')
    results.append(m.result('native_counter_lock_failure_returns_zero_NOT_no_open_handles_proof',value))
    m=Machine(raw,handles=[(1,1),(1,2),(2,1),(1,0)]);value=m.call(COUNT,[TABLE,1])
    check(value==2 and m.names()==['REL_handle_table_lock','REL_handle_table_unlock'],'exact drive count')
    results.append(m.result('native_counter_filters_in_use_and_drive',value))
    return results


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--raw',type=Path,required=True);parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args();source=pin(args.raw);check(source['sha256']==RAW_SHA,'original source pin')
    results=run(args.raw.read_bytes());check(pin(args.raw)==source,'source changed')
    receipt=dict(schema='si34-original-ARM-live-VFS-admission-fixtures/1',source=source,passed=True,cases=len(results),
        results=results,original_code_patched=False,code_executed='Original ARM preemption/suspend-context/checked-semaphore/VFS-unmount/REL-unmount/handle-count/commit-dispatch instructions',
        fixtures=['kernel task/protection/scheduling','VFS wait/release','mount/drive lookup','handle-table lock',
                  'lower media commit/teardown','VFS event/cleanup','unchecked native semaphore obtain'],
        live_stock_OS=False,thread_or_interrupt_exclusion_proven=False,media_persistence_proven=False,
        physical_execution=False,tool=pin(Path(__file__)))
    args.output.parent.mkdir(parents=True,exist_ok=True)
    with args.output.open('x')as stream:stream.write(json.dumps(receipt,indent=2)+'\n')
    print(json.dumps(dict(report=pin(args.output),passed=True,cases=len(results))))


if __name__=='__main__':main()
