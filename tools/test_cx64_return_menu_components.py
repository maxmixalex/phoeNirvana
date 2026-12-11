#!/usr/bin/env python3
"""Execute the compiled ARM native menu adapter against explicit native mocks.

These fixtures prove module control flow, not original-OS UI or shutdown.
"""
import argparse
import json
from pathlib import Path
import struct
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_ARM,UC_HOOK_CODE
from unicorn.arm_const import UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3,UC_ARM_REG_LR,UC_ARM_REG_PC,UC_ARM_REG_SP
from build_cx64_return_components import load_component, pin, check, BASE, RANGES
START, END = RANGES['menu']
def load_module(path): return load_component(path,'menu')
_LAST = None

REGS=(UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3)
STOP=0x10004000

class Machine:
    def __init__(self,manifest,language=b'en',answer=0x13ef,document=0,close_after=0,item=0x13802000):
        global _LAST
        if _LAST is not None: _LAST.close()
        _LAST = self
        self.manifest,self.page,self.symbols=load_module(manifest)
        self.u=Uc(UC_ARCH_ARM,UC_MODE_ARM);self.u.mem_map(BASE,0x4000000)
        self.u.mem_write(START,bytes(self.page));self.u.mem_write(0x114592c4,language+b'\0')
        self.answer=answer;self.document=document;self.close_after=close_after;self.item=item;self.events=[]
        self.hook_id=self.u.hook_add(UC_HOOK_CODE,self.hook)
    def close(self):
        if hasattr(self, "u"):
            self.u.hook_del(self.hook_id)
            self.u.mem_unmap(BASE, 64 << 20)
            del self.u

    def u16(self,address):
        data=bytearray()
        for i in range(200):
            value=bytes(self.u.mem_read(address+2*i,2))
            if value==b'\0\0':return data.decode('utf-16-le')
            data.extend(value)
        raise AssertionError('unterminated label')
    def hook(self,u,address,size,user):
        if address==STOP:u.emu_stop();return
        args=[u.reg_read(r) for r in REGS];value=None
        if address==self.symbols['pnret_original_settings']:value=0x13801000;self.events.append(('original-menu',))
        elif address==0x10061c3c:value=0x114592c4
        elif address==0x1025ead8:
            self.events.append(('item',self.u16(args[0]),args[1],args[2],args[3]));value=self.item
        elif address==0x1025ea14:self.events.append(('enabled',args[0],args[1]));value=0
        elif address==0x1025eabc:self.events.append(('append',args[0],args[1]));value=0
        elif address==0x10041044:
            self.events.append(('confirm',self.u16(args[1]),self.u16(args[2])));value=self.answer
        elif address==0x10041648:
            self.events.append(('error',self.u16(args[1]),self.u16(args[2])));value=0
        elif address==0x1004b704:value=self.document
        elif address==0x10028684:
            self.events.append(('native-close',));self.document=self.close_after;value=1
        if value is not None:u.reg_write(UC_ARM_REG_R0,value);u.reg_write(UC_ARM_REG_PC,u.reg_read(UC_ARM_REG_LR))
    def call(self,name,*args):
        self.u.reg_write(UC_ARM_REG_SP,0x113ff000);self.u.reg_write(UC_ARM_REG_LR,STOP)
        for reg,value in zip(REGS,args):self.u.reg_write(reg,value)
        self.u.emu_start(self.symbols[name],STOP,count=100000)
        assert self.u.reg_read(UC_ARM_REG_PC)==STOP,'module did not return'
        value=self.u.reg_read(UC_ARM_REG_R0)
        return value-(1<<32) if value&0x80000000 else value
    def word(self,name,offset=0):return struct.unpack('<I',self.u.mem_read(self.symbols[name]+offset,4))[0]

def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--module',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True);args=parser.parse_args();cases=[]
    for language,label in [(b'en','Return to Original OS...'),(b'zh_CN','返回原厂系统...')]:
        m=Machine(args.module,language=language);assert m.call('pnret_cx64_settings')==0x13801000
        assert m.events[0]==('original-menu',) and m.events[1][1]==label and m.events[-1]==('append',0x13801000,0x13802000)
        assert m.word('pnret_cx64_menu_builds')==1
        cases.append(dict(name='native_menu_'+language.decode(),events=m.events))
    m=Machine(args.module,item=0);m.call('pnret_cx64_settings');assert len(m.events)==2
    cases.append(dict(name='allocation_failure_preserves_menu',events=m.events))
    for event in (0x14c09,0,0x14c0c):
        m=Machine(args.module);m.call('pnret_cx64_activate',0,0x34,event);assert not m.events
        cases.append(dict(name='nonactivation_'+hex(event),events=m.events))
    for answer in (0x13f0,0x13f1,0x13f2,-1):
        m=Machine(args.module,answer=answer&0xffffffff);m.call('pnret_cx64_activate',0,0x34,0x14c0b)
        assert len(m.events)==1 and m.events[0][0]=='confirm' and m.word('pnret_cx64_receipt',12)==0
        cases.append(dict(name='nonaffirmative_'+str(answer),events=m.events))
    m=Machine(args.module,document=0x13808000);m.call('pnret_cx64_activate',0,0x34,0x14c0d)
    assert [e[0] for e in m.events]==['confirm','error'] and m.document==0x13808000
    assert m.word('pnret_cx64_receipt',20)==((-5490)&0xffffffff)
    cases.append(dict(name='missing_backend_preserves_document',events=m.events))
    for before,after,expected in [(0,0,0),(0x13808000,0,0),(0x13808000,0x13808000,1),(0x13808000,0x13809000,-5404)]:
        m=Machine(args.module,document=before,close_after=after)
        assert m.call('pnret_cx64_close_documents',0)==expected
        assert len(m.events)==bool(before)
        cases.append(dict(name='document_'+str(expected)+'_'+hex(before)+'_'+hex(after),events=m.events))
    report=dict(schema='cx64-native-return-menu-ARM-components/1',passed=True,cases=cases,
        compiled_module=pin(args.module),fixture=pin(__file__),actual_original_UI_executed=False,
        actual_original_close_executed=False,actual_shutdown_executed=False,physical_execution=False)
    with args.output.open('x') as stream:stream.write(json.dumps(report,indent=2,ensure_ascii=False)+'\n')
    print(json.dumps(dict(result=pin(args.output),cases=len(cases),passed=True)))

if __name__ == '__main__':
    try: main()
    finally:
        if _LAST is not None: _LAST.close()
