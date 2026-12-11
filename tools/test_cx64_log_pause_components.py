#!/usr/bin/env python3
"""Check compiled logger barrier sequencing against explicit native mocks.

The queue/ACK and stream APIs are mocks. Whole-OS worker scheduling and actual
storage are separately observed through the ordinary Launcher diagnostic.
"""
import argparse
import json
from pathlib import Path
import struct
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_ARM,UC_HOOK_CODE
from unicorn.arm_const import UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_PC,UC_ARM_REG_LR,UC_ARM_REG_SP,UC_ARM_REG_CPSR
from build_cx64_return_components import load_component,pin,BASE,RANGES,check
START,END=RANGES['menu']
def load_module(path):return load_component(path,'menu')
_LAST=None

STOP=0x10004000
RECEIPT=0x13ff0000
TASK=0x138e0000
LOGGER=0x114aec90

class Machine:
    def __init__(self,module,**options):
        global _LAST
        if _LAST is not None:_LAST.close()
        _LAST=self
        _,page,self.symbols=load_module(module)
        self.u=Uc(UC_ARCH_ARM,UC_MODE_ARM);self.u.mem_map(BASE,64<<20)
        self.u.mem_write(START,bytes(page));self.options=options;self.events=[]
        self.put(LOGGER+12,0x5441534b);self.put(LOGGER+0x5c,0x100b10f8)
        self.put(0x113d6670,options.get('closed',0));self.put(0x1147fa58,options.get('events',1))
        self.put(0x11459494,0x13801000)
        self.hook_id=self.u.hook_add(UC_HOOK_CODE,self.hook)
    def close(self):
        if getattr(self,'u',None) is not None:
            self.u.hook_del(self.hook_id);self.u.mem_unmap(BASE,64<<20)
            del self.u
    def word(self,a):return struct.unpack('<I',self.u.mem_read(a,4))[0]
    def put(self,a,v):self.u.mem_write(a,struct.pack('<I',v&0xffffffff))
    def ret(self,v):self.u.reg_write(UC_ARM_REG_R0,v&0xffffffff);self.u.reg_write(UC_ARM_REG_PC,self.u.reg_read(UC_ARM_REG_LR))
    def acknowledge(self):
        self.put(0x1147fa58,self.options.get('after_events',2))
        self.u.mem_write(LOGGER+0x18,bytes([self.options.get('task_state',7)]))
        self.u.reg_write(UC_ARM_REG_LR,self.command_return);self.ret(0)
    def hook(self,u,pc,size,user):
        if pc==STOP:u.emu_stop();return
        if pc==STOP+4:self.acknowledge();return
        if pc==0x10429b58:self.ret(self.options.get('task',TASK));return
        if pc==0x10424170:
            self.events.append('flush');self.ret(self.options.get('flush',0));return
        if pc==0x1042403c:
            self.events.append('close');self.ret(self.options.get('close',0));return
        if pc==0x100adbb4:
            check(u.reg_read(UC_ARM_REG_R0)==4 and u.reg_read(UC_ARM_REG_R1)==200,'pause command ABI')
            self.events.append('request4');status=self.options.get('request',0)
            if status:self.ret(status);return
            self.command_return=u.reg_read(UC_ARM_REG_LR)
            if self.options.get('missing_close'):self.acknowledge();return
            u.reg_write(UC_ARM_REG_LR,STOP+4);u.reg_write(UC_ARM_REG_PC,self.symbols['pnlog_cx64_close_stream']);return
        if pc==0x100adcac:
            self.events.append('resume');self.put(0x113d6670,0);self.put(0x1147fa58,1)
            if self.options.get('missing_file'):self.put(0x11459494,0)
            self.ret(self.options.get('resume',0));return
        check(START<=pc<END,'unexpected native dependency '+hex(pc))
    def call(self,name):
        self.u.reg_write(UC_ARM_REG_CPSR,self.options.get('cpsr',0x13))
        self.u.reg_write(UC_ARM_REG_SP,0x13fff000);self.u.reg_write(UC_ARM_REG_LR,STOP)
        self.u.reg_write(UC_ARM_REG_R0,RECEIPT)
        self.u.emu_start(self.symbols[name],STOP,count=100000)
        check(self.u.reg_read(UC_ARM_REG_PC)==STOP,'barrier did not return')
        value=self.u.reg_read(UC_ARM_REG_R0);return value-(1<<32)if value&0x80000000 else value
    def receipt(self):
        fields=struct.unpack('<6I3i',self.u.mem_read(RECEIPT,36))
        return dict(zip(('state','task','close_before','close_after','paused_events','paused_task_state',
                         'pause_status','resume_status','result'),fields))

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--module',type=Path,required=True)
    p.add_argument('--output',type=Path,required=True);a=p.parse_args();cases=[]
    for name,options,result in [('success',{},0),('irq',{'cpsr':0x12},-5601),
        ('masked',{'cpsr':0x93},-5601),('no_task',{'task':0},-5601),
        ('logger_self',{'task':LOGGER},-5601),('already_closed',{'closed':1},-5602),
        ('already_paused',{'events':2},-5602),('command_error',{'request':-51},-5603),
        ('missing_close',{'missing_close':True},-5604),('flush_error',{'flush':-1},-5604),
        ('close_error',{'close':-1},-5604),('still_enabled',{'after_events':3},-5605),
        ('worker_not_paused',{'task_state':4},-5605)]:
        m=Machine(a.module,**options);check(m.call('pnlog_cx64_pause')==result,name)
        if result==0:
            check(m.receipt()['state']==2 and m.events==['request4','flush','close'],'pause order')
            check(m.call('pnlog_cx64_resume')==0 and m.receipt()['state']==4,'resume')
        else:
            before=list(m.events);check(m.call('pnlog_cx64_resume')==-5601,'failed pause resumed')
            check(m.events==before,'failed pause made resume call')
        cases.append(dict(name=name,passed=True,receipt=m.receipt(),events=m.events))
    for name,options in [('resume_error',{'resume':-51}),('resume_without_file',{'missing_file':True})]:
        m=Machine(a.module,**options);check(m.call('pnlog_cx64_pause')==0,'pause')
        check(m.call('pnlog_cx64_resume')==-5606 and m.receipt()['state']==3,'resume failure')
        cases.append(dict(name=name,passed=True,receipt=m.receipt(),events=m.events))
    for name,status in [('IRQ_resume',0x12),('masked_resume',0x93)]:
        m=Machine(a.module);check(m.call('pnlog_cx64_pause')==0,'pause')
        m.options['cpsr']=status;before=list(m.events)
        check(m.call('pnlog_cx64_resume')==-5601 and m.events==before,'invalid-context resume')
        cases.append(dict(name=name,passed=True,receipt=m.receipt(),events=m.events))
    report=dict(schema='si34-CX64-logger-pause-ARM-fixtures/1',passed=True,cases=cases,
        compiled_module=pin(a.module),fixture=pin(__file__),
        mocks=['native task identity','queue/ACK scheduling','stream flush/close','native resume'],
        original_worker_executed=False,media_persistence_proved=False,physical_execution=False)
    with a.output.open('x')as f:f.write(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(result=pin(a.output),cases=len(cases),passed=True)))

if __name__=='__main__':
    try:main()
    finally:
        if _LAST is not None:_LAST.close()
