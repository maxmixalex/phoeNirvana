#!/usr/bin/env python3
"""Compiled outer coordinator failure gates with explicit synthetic native state.

Gateway, task lifecycle and allocator calls are mocked. No original watchdog,
resident stack, device controller or filesystem is executed in this matrix.
It verifies that an incomplete close or cleanup cannot reach the restart call.
"""
import argparse
import gzip
import json
from pathlib import Path
import struct
import sys
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_HOOK_CODE
from unicorn.arm_const import (UC_ARM_REG_R0, UC_ARM_REG_PC, UC_ARM_REG_LR,
    UC_ARM_REG_SP, UC_ARM_REG_CPSR, UC_ARM_REG_CP_REG)
from si34_cm24_outer_return import load_outer, pin, check, BASE, START, END

TASK, WD, STOP = 0x114aefbc, 0x11406ee4, 0x10004000


class Machine:
    def __init__(self, module, fault=None):
        self.manifest, page, self.symbols = load_outer(module)
        self.m = self.manifest['bindings']['macros']
        self.u = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        self.u.mem_map(BASE, 32 << 20)
        self.u.mem_write(START, bytes(page))
        self.u.reg_write(UC_ARM_REG_CP_REG, (15,0,0,2,0,0,0,0x10600000))
        self.fault, self.events, self.stopped = fault, [], None
        self.receipt = self.symbols['pnret_cm24_outer_receipt']
        i = self.m['PNOUT_INNER_RECEIPT']
        for off, value in ((0,0x34524950),(4,6),(8,TASK),(36,2),(192,1)):
            self.put(i+off, value)
        self.put(0x1149a060,TASK);self.put(0x1149a068,TASK)
        self.put(0x113d6670,1);self.byte(0x114aeca8,7)
        for j in range(8):
            self.put(0x114ccaf8+40*j+12,0x53454d41)
            self.put(0x114ccaf8+40*j+24,1)
        config = [0x33475350,*[self.m['PNOUT_'+n]for n in
            ('PRIVATE_TTBR','PRIVATE_STACK','SERVICE_ENTRY','EPOCH','SECTORS')]]
        self.u.mem_write(self.m['PNOUT_CONFIG'],struct.pack('<6I',*config))
        self.put(self.m['PNOUT_READY'],1);self.put(self.m['PNOUT_CALLS'],10)
        self.put(self.m['PNOUT_HANDLES'],0xffffffff);self.put(self.m['PNOUT_HANDLES']+4,0xffffffff)
        self.put(self.m['PNOUT_REQUEST']+28,10)
        self.byte(WD+0x5c,2);self.put(WD+0x6c,0x5441534b)
        self.byte(WD+0x78,2);self.put(WD+0xbc,0x10338f14)
        self.put(WD+0x108,0x119f0000);self.put(WD+0x84,0x119f0000)
        self.put(WD+0x88,0x119f0000+2040)
        self.u.hook_add(UC_HOOK_CODE,self.hook)

    def put(self,a,v):self.u.mem_write(a,struct.pack('<I',v&0xffffffff))
    def word(self,a):return struct.unpack('<I',self.u.mem_read(a,4))[0]
    def byte(self,a,v):self.u.mem_write(a,bytes([v]))
    def reg(self,n):return self.u.reg_read(n)
    def ret(self,v=0):
        self.u.reg_write(UC_ARM_REG_R0,v&0xffffffff)
        self.u.reg_write(UC_ARM_REG_PC,self.reg(UC_ARM_REG_LR))
    def after_shutdown(self):
        m=self.m
        self.put(m['PNOUT_READY'],0);self.put(m['PNOUT_CLOSED'],1);self.put(m['PNOUT_CALLS'],11)
        self.u.mem_write(m['PNOUT_REQUEST'],struct.pack('<10I',0x33524e50,1,4,m['PNOUT_EPOCH'],0,0,0,11,0,0))
        self.put(m['PNOUT_STATS']+16,11);self.put(m['PNOUT_STATS']+60,1)
        self.put(m['PNOUT_LIFECYCLE'],3);self.put(m['PNOUT_PHYSICAL'],4)
        self.put(m['PNOUT_RELEASE'],1);self.put(m['PNOUT_RELEASE']+4,4)
        self.put(m['PNOUT_CONTROLLER'],0x20);self.put(m['PNOUT_NAND'],0x40)
        self.u.mem_write(m['PNOUT_HEAP'],struct.pack('<4I',0x314b4c42,m['PNOUT_HEAP_BYTES']-16,0,0xffffffff))
        faults={
            'ack_sequence':(m['PNOUT_REQUEST']+28,10),'ack_operation':(m['PNOUT_REQUEST']+8,3),
            'ack_status':(m['PNOUT_REQUEST']+32,-1),'ack_count':(m['PNOUT_REQUEST']+36,1),
            'gateway_call_count':(m['PNOUT_CALLS'],10),'gateway_not_closed':(m['PNOUT_CLOSED'],0),
            'gateway_still_ready':(m['PNOUT_READY'],1),'gateway_fault':(m['PNOUT_FAULT'],1),
            'alias_reappeared':(m['PNOUT_HANDLES']+4,0),
            'resident_busy':(m['PNOUT_STATS']+8,1),'resident_fault':(m['PNOUT_STATS']+12,1),
            'resident_not_closed':(m['PNOUT_LIFECYCLE'],2),'physical_not_released':(m['PNOUT_PHYSICAL'],1),
            'fim_remains':(m['PNOUT_PHYSICAL']+8,1),'fml_remains':(m['PNOUT_PHYSICAL']+12,1),
            'vbf_remains':(m['PNOUT_PHYSICAL']+16,1),'format_denial':(m['PNOUT_PHYSICAL']+32,1),
            'release_unstarted':(m['PNOUT_RELEASE'],0),'release_partial':(m['PNOUT_RELEASE']+4,3),
            'vbf_error':(m['PNOUT_RELEASE']+20,-1),'fml_error':(m['PNOUT_RELEASE']+24,-1),
            'fim_error':(m['PNOUT_RELEASE']+28,-1),'controller_busy':(m['PNOUT_CONTROLLER'],0),
            'nand_busy':(m['PNOUT_NAND'],0),'heap_magic':(m['PNOUT_HEAP'],0),
            'heap_previous':(m['PNOUT_HEAP']+12,0),'heap_overrun':(m['PNOUT_HEAP']+4,m['PNOUT_HEAP_BYTES']),
            'heap_live_mismatch':(m['PNOUT_STATS']+52,16),'heap_blocks_mismatch':(m['PNOUT_STATS']+60,2),
            'lock_count_without_key':(m['PNOUT_LOCKS']+4,1),'lock_live_mismatch':(m['PNOUT_STATS']+68,1)}
        if self.fault in faults:self.put(*faults[self.fault])
        if self.fault=='held_lock':
            self.put(m['PNOUT_LOCKS'],0x11000000);self.put(m['PNOUT_LOCKS']+8,1)
            self.put(m['PNOUT_STATS']+68,1)
        if self.fault=='changed_ttbr':self.u.reg_write(UC_ARM_REG_CP_REG,(15,0,0,2,0,0,0,0x10604000))

    def hook(self,u,pc,size,user):
        if pc==STOP:self.stopped='returned';u.emu_stop();return
        if pc==self.symbols['pnret_cm24_outer_failed']:
            self.stopped='failed';u.emu_stop();return
        if pc==self.m['PNOUT_SHUTDOWN']:
            self.events.append('PNR_SHUTDOWN')
            if self.fault=='observe_gateway_only':self.stopped='gateway-entry';u.emu_stop();return
            if self.fault=='shutdown_error':self.ret(-1);return
            self.after_shutdown();self.ret();return
        if pc==0x1042bd70:
            check(self.reg(UC_ARM_REG_R0)==0xffffffff,'native interrupt mask ABI')
            self.events.append('mask_IF');u.reg_write(UC_ARM_REG_CPSR,self.reg(UC_ARM_REG_CPSR)|0xc0)
            self.ret();return
        if pc==0x10339074:
            self.events.append('native_watchdog_entry');self.stopped='watchdog';u.emu_stop();return
        if pc==0x1042a624:
            self.events.append('terminate')
            if self.fault!='terminate_bad_state':self.byte(WD+0x78,12)
            self.ret(-1 if self.fault=='terminate_error'else 0);return
        if pc==0x1042a850:
            self.events.append('delete')
            if self.fault!='delete_bad_state':self.put(WD+0x6c,0)
            self.ret(-1 if self.fault=='delete_error'else 0);return
        if pc==0x103a8eec:
            self.events.append('free')
            self.ret(-1 if self.fault=='free_error'else 0);return
        check(START<=pc<END,'unexpected native dependency '+hex(pc))

    def call(self,name,arg=None,cpsr=0x13):
        self.stopped=None
        self.u.reg_write(UC_ARM_REG_CPSR,cpsr)
        self.u.reg_write(UC_ARM_REG_SP,0x11fff000)
        self.u.reg_write(UC_ARM_REG_LR,STOP)
        self.u.reg_write(UC_ARM_REG_R0,self.receipt if arg is None else arg)
        self.u.emu_start(self.symbols[name],STOP,count=200000)
        if self.reg(UC_ARM_REG_PC)==STOP:self.stopped='returned'
        check(self.stopped is not None,'coordinator exceeded fixture instruction bound')
        if self.stopped!='returned':return self.stopped
        value=self.reg(UC_ARM_REG_R0)
        return value-(1<<32)if value&0x80000000 else value

    def report(self):
        return dict(stage=self.word(self.receipt+4),result=struct.unpack('<i',self.u.mem_read(self.receipt+24,4))[0],
            proof=self.word(self.receipt+52),restart_requested=self.word(self.receipt+56),
            cleanup_mask=self.word(self.receipt+64),events=list(self.events))


def observed_preclose(module,old_module,result_path):
    """Read a failed ordinary endpoint, then copy it into an explicit fixture.

    The source snapshot is never edited or resumed. Only the isolated Unicorn
    copy receives the newly compiled page/zero receipt and observed entry CPSR.
    Stop before gateway execution; no filesystem, MMIO or original task API runs.
    """
    sys.path.insert(0,str(Path(__file__).resolve().parent/'si34_launcher_handoff'))
    from read_stock_vfs import read_ram, Memory
    old,old_page,old_symbols=load_outer(old_module)
    r=json.loads(result_path.read_text());s=r['summary'];snapshot=result_path.parent/'final.snp'
    check(not r['model_segment_accepted'] and r['paired_state']is None and
          r['source_inputs_unchanged'] and not r['guest_registers_or_PC_changed'] and
          not s['machine_resets'] and all(e['applied']for e in s['timed_key_events']),
          'fixture source must be the stopped, unmodified ordinary failure')
    ram,_=read_ram(snapshot,s);mem=Memory(ram,s['ttbr'])
    for load in old['loads']:
        if load['flags']==5:
            lo,n=load['address'],load['bytes']
            check(mem.physical(lo,n)==old_page[lo-START:lo-START+n],'observed original outer RX differs')
    old_receipt=old_symbols['pnret_cm24_outer_receipt']
    check(mem.p32(old_receipt+4)==0x80000001 and
          struct.unpack('<i',mem.physical(old_receipt+24,4))[0]==-5902,'unexpected source failure')
    trace_path=result_path.parent/'trace.jsonl.gz'
    with gzip.open(trace_path,'rt')as f:events=[json.loads(line)for line in f]
    entries=[e for e in events if e.get('kind')=='pc-watch' and e['pc']==old_symbols['pnret_cm24_outer_close']]
    check(len(entries)==1,'ordinary outer entry missing or repeated')
    entry=entries[0]
    check(not entry['cpsr']&0xc0 and entry['cpsr']&31 in (0x13,0x1f),'ordinary entry context differs')
    m=Machine(module,'observe_gateway_only')
    check(m.manifest['bindings']['macros']==old['bindings']['macros'] and
          m.manifest['bindings']['runtime']==old['bindings']['runtime'],
          'observed fixture must retain exact resident bindings')
    aliases=[mem.p32(m.m['PNOUT_HANDLES']+4*i)for i in range(2)]
    check(aliases==[0xffffffff,0xffffffff],'observed closed alias sentinel differs')
    m.u.mem_write(BASE,ram)
    _,new_page,_=load_outer(module)
    m.u.mem_write(START,bytes(new_page))
    m.u.reg_write(UC_ARM_REG_CP_REG,(15,0,0,2,0,0,0,entry['ttbr']))
    check(m.call('pnret_cm24_outer_close',cpsr=entry['cpsr'])=='gateway-entry',
          'observed native preconditions did not reach the sole shutdown entry')
    check(m.report()['stage']==1 and m.report()['result']==0,'observed preclose failed')
    return dict(name='actual_closed_snapshot_preconditions_in_explicit_fixture',passed=True,
        result=pin(result_path),snapshot=pin(snapshot),trace=pin(trace_path),old_module=pin(old_module),
        closed_aliases=aliases,entry_context=entry,fixture=m.report(),
        watchdog=dict(mode=mem.physical(WD+0x5c,1)[0],magic=mem.p32(WD+0x6c),
            state=mem.physical(WD+0x78,1)[0],entry=mem.p32(WD+0xbc),stack=mem.p32(WD+0x108),
            low=mem.p32(WD+0x84),high=mem.p32(WD+0x88)),
        explicit_fixture_changes=['new compiled outer page and its zero receipt','observed original entry CPSR and TTBR',
            'synthetic stack and return sentinel','stop before PNR_SHUTDOWN'],
        source_snapshot_changed=False,ordinary_guest_resumed=False,original_gateway_executed=False)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--module',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
    p.add_argument('--pre-shutdown-result',type=Path);p.add_argument('--pre-shutdown-module',type=Path)
    a=p.parse_args();cases=[]
    check(bool(a.pre_shutdown_result)==bool(a.pre_shutdown_module),'both observed source arguments required')
    if a.pre_shutdown_result:cases.append(observed_preclose(a.module,a.pre_shutdown_module,a.pre_shutdown_result))
    m=Machine(a.module);check(m.call('pnret_cm24_outer_close')==0,'close success')
    check(m.report()['stage']==3 and m.report()['proof']==0x7f,'release proof')
    check(m.call('pnret_cm24_native_restart')=='watchdog','admitted restart')
    for name,arg in [('terminate',WD+0x60),('delete',WD+0x60),('free',0x119f0000)]:
        check(m.call('pnret_cm24_watchdog_'+name,arg,cpsr=0xd3)==0,'native cleanup '+name)
    check(m.report()['cleanup_mask']==7,'native cleanup order')
    cases.append(dict(name='success_with_mocked_shutdown_and_watchdog',passed=True,**m.report()))
    faults=('shutdown_error ack_sequence ack_operation ack_status ack_count gateway_call_count gateway_not_closed '
        'gateway_still_ready gateway_fault alias_reappeared resident_busy resident_fault resident_not_closed physical_not_released '
        'fim_remains fml_remains vbf_remains format_denial release_unstarted release_partial vbf_error fml_error '
        'fim_error controller_busy nand_busy heap_magic heap_previous heap_overrun heap_live_mismatch '
        'heap_blocks_mismatch lock_count_without_key lock_live_mismatch held_lock changed_ttbr').split()
    for fault in faults:
        m=Machine(a.module,fault);check(m.call('pnret_cm24_outer_close')<0,fault)
        check(m.report()['stage']&0x80000000,'close failure not terminal')
        check(m.call('pnret_cm24_outer_close')==-5901 and m.events==['PNR_SHUTDOWN'],'close retried')
        check(m.call('pnret_cm24_native_restart')=='failed' and m.events==['PNR_SHUTDOWN'],'failed close reached restart')
        cases.append(dict(name=fault,passed=True,**m.report()))
    for fault in ('inner_incomplete','mounted_volume','registered_device','busy_VFS','current_task','gateway_busy','gateway_closed','gateway_unready','open_alias','open_alias_zero','second_open_alias_zero','bad_config','sequence_exhausted','IRQ','masked'):
        m=Machine(a.module)
        mutate={
            'inner_incomplete':(m.m['PNOUT_INNER_RECEIPT']+4,5),'mounted_volume':(0x114cc7d8+12,1),
            'registered_device':(0x114cb478+24,1),'busy_VFS':(0x114ccaf8+24,0),
            'current_task':(0x1149a060,0),'gateway_busy':(m.m['PNOUT_BUSY'],1),
            'gateway_closed':(m.m['PNOUT_CLOSED'],1),'gateway_unready':(m.m['PNOUT_READY'],0),
            'open_alias':(m.m['PNOUT_HANDLES'],1),'open_alias_zero':(m.m['PNOUT_HANDLES'],0),
            'second_open_alias_zero':(m.m['PNOUT_HANDLES']+4,0),'bad_config':(m.m['PNOUT_CONFIG'],0),
            'sequence_exhausted':(m.m['PNOUT_REQUEST']+28,0xffffffff)}
        if fault in mutate:m.put(*mutate[fault])
        check(m.call('pnret_cm24_outer_close',cpsr={'IRQ':0x12,'masked':0x93}.get(fault,0x13))<0 and not m.events,fault)
        cases.append(dict(name=fault,passed=True,**m.report()))
    for fault in ('watchdog_mode','watchdog_magic','watchdog_state','watchdog_entry','watchdog_stack'):
        m=Machine(a.module);check(m.call('pnret_cm24_outer_close')==0,'close')
        if fault=='watchdog_mode':m.byte(WD+0x5c,1)
        elif fault=='watchdog_state':m.byte(WD+0x78,0)
        else:m.put({'watchdog_magic':WD+0x6c,'watchdog_entry':WD+0xbc,'watchdog_stack':WD+0x108}[fault],0)
        check(m.call('pnret_cm24_native_restart')=='failed' and m.events==['PNR_SHUTDOWN'],fault)
        cases.append(dict(name=fault,passed=True,**m.report()))
    for fault in ('terminate_error','terminate_bad_state','delete_error','delete_bad_state','free_error'):
        m=Machine(a.module,fault);check(m.call('pnret_cm24_outer_close')==0,'close')
        check(m.call('pnret_cm24_native_restart')=='watchdog','restart entry')
        for name,arg in [('terminate',WD+0x60),('delete',WD+0x60),('free',0x119f0000)]:
            result=m.call('pnret_cm24_watchdog_'+name,arg,cpsr=0xd3)
            if result=='failed':break
            check(result==0,'unexpected cleanup result')
        check(result=='failed' and m.report()['stage']&0x80000000,fault)
        cases.append(dict(name=fault,passed=True,**m.report()))
    for name,arg in [('terminate',WD+0x60),('delete',WD+0x60),('free',0x119f0000)]:
        m=Machine(a.module,name+'_error')
        check(m.call('pnret_cm24_watchdog_'+name,arg,cpsr=0xd3)==-1 and
              m.report()['stage']==0 and m.report()['cleanup_mask']==0,'unrelated native cleanup changed')
        cases.append(dict(name='outside_return_'+name,passed=True,**m.report()))
    for name,arg in [('terminate',TASK),('delete',WD+0x60),('free',0x119f0000)]:
        m=Machine(a.module);check(m.call('pnret_cm24_outer_close')==0,'close')
        check(m.call('pnret_cm24_native_restart')=='watchdog','restart entry')
        before=list(m.events)
        check(m.call('pnret_cm24_watchdog_'+name,arg,cpsr=0xd3)=='failed' and m.events==before,
              'invalid cleanup ownership or order reached native API')
        cases.append(dict(name='invalid_cleanup_'+name,passed=True,**m.report()))
    report=dict(schema='si34-CM24-outer-return-ARM-fixtures/1',passed=True,cases=cases,module=pin(a.module),
        fixture=pin(__file__),mocked=['TASK and inner receipt','native tables','gateway/resident shutdown',
        'watchdog entry and task/heap APIs'],original_resident_executed=False,original_watchdog_executed=False,
        NAND_or_MMIO_executed=False,completed_exit=False,physical_execution=False)
    with a.output.open('x')as f:f.write(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(result=pin(a.output),cases=len(cases),passed=True)))


if __name__=='__main__':main()
