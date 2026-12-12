#!/usr/bin/env python3
"""Execute paired Boot terminal -> display ARM/Thumb code, with native call fixtures.

This is an isolated component experiment. It does not run a complete guest or
claim that a physical panel, watchdog or storage service was exercised.
"""
import argparse
import json
from pathlib import Path
from unicorn.arm_const import UC_ARM_REG_CPSR,UC_ARM_REG_SP,UC_ARM_REG_LR,UC_ARM_REG_R0
from build_si34_boot_recovery import load_module
from build_si34_boot_display import load_module as load_display
from test_si34_boot_display_arm import Fixture,BASE,DECODER,FRAME,FRAME_BYTES,NATIVE,SP,STOP
from si34_cm24_return import pin,check

def verify(path):
    bm,bb,bs=load_module(path)
    check(bm['native_error_UI_implemented'] is True,'paired startup error display required')
    dm,db,ds=load_display(bm['boot_display_module']['path'])
    check(bs['pnna_error']==ds['pnna_error'],'Boot import must be exact ARM display entry')
    rows=[]
    class TerminalFixture(Fixture):
        def code(self,uc,pc,size,unused):
            if pc==0x103a84a0:
                assert uc.reg_read(UC_ARM_REG_R0)==8
                self.calls.append('original-preemption-fixture');self.ret(5);return
            if pc==0x10338ee4:
                self.calls.append('original-watchdog-feed-boundary');uc.emu_stop();return
            super().code(uc,pc,size,unused)
    for label in ('owned-native','released','unknown-frame'):
        f=TerminalFixture(db,ds,Path(dm['original']['path']).read_bytes())
        f.display_abi=dm.get('ABI',1);assert f.take()==1
        f.control=1;f.call('pnna_lcd_dispatch',BASE+0x2000,BASE+0x1000)
        assert f.state()[0]==3
        f.uc.mem_write(bm['module_start'],bb)
        receipt=bs['pnbr_cm24'];f.words(receipt+24,[0xffffe88a])
        if label=='released':f.words(ds['pnna_state'],[4])
        if label=='unknown-frame':f.words(0xc0000010,[FRAME,FRAME])
        before=bytes(f.uc.mem_read(NATIVE,FRAME_BYTES));before_temporary=bytes(f.uc.mem_read(FRAME,FRAME_BYTES))
        f.calls=[];f.writes=[];f.uc.reg_write(UC_ARM_REG_CPSR,0x60000013)
        f.uc.reg_write(UC_ARM_REG_SP,SP);f.uc.reg_write(UC_ARM_REG_LR,STOP)
        f.uc.emu_start(bs['pnbr_cm24_terminal'],STOP+4,count=3000000)
        assert f.calls==['original-preemption-fixture','original-watchdog-feed-boundary']
        assert f.word(receipt+4)==255 and f.word(receipt+24)==0xffffe88a
        assert f.word(receipt+96)==0 and f.word(receipt+100)==5
        changed=bytes(f.uc.mem_read(NATIVE,FRAME_BYTES))!=before
        assert changed==(label=='owned-native')
        assert bytes(f.uc.mem_read(FRAME,FRAME_BYTES))==before_temporary
        assert all(0x18000000<=a<a+n<=0x18010000 or
                   bm['module_start']<=a<a+n<=bm['reserved_end'] or
                   dm['module_start']<=a<a+n<=dm['module_start']+dm['module_bytes'] or
                   NATIVE<=a<a+n<=NATIVE+FRAME_BYTES for a,n,_ in f.writes)
        assert f.uc.reg_read(UC_ARM_REG_CPSR)&0xff==0x13
        rows.append(dict(case=label,terminal_code_executed=True,display_code_executed=True,
                         visible_frame_changed=changed,storage_service_calls=0,
                         writes_bounded_to_stack_receipts_and_owned_frame=True,
                         original_preemption_and_watchdog='explicit fixture boundary'))
        f.close()
    Fixture.previous=None
    return dict(schema='si34-paired-startup-error-component/1',passed=True,boot=pin(path),
                display=bm['boot_display_module'],tool=pin(__file__),
                display_fixture=pin(Path(__file__).with_name('test_si34_boot_display_arm.py')),
                cases=rows,actual_ARM_Thumb=True,whole_system_test=False,physical_execution=False,
                SI5_qualified=False)

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--boot',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
    a=p.parse_args();r=verify(a.boot)
    with a.output.open('x') as f:json.dump(r,f,indent=2);f.write('\n')
    print(json.dumps(pin(a.output)))
