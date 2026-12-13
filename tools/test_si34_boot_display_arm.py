#!/usr/bin/env python3
"""Actual native display-owner ARM with explicit MMIO/native-call boundaries.

The existing OS allocator, panel SPI service and reset entry are intercepted;
their physical behavior is not claimed. Ownership and all loops run as ARM.
"""
import argparse
import gc
import resource
import json
from pathlib import Path
import struct
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_ARM,UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE
from unicorn.arm_const import (UC_CPU_ARM_926,UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,
    UC_ARM_REG_R3,UC_ARM_REG_R4,UC_ARM_REG_R5,UC_ARM_REG_R6,UC_ARM_REG_R7,UC_ARM_REG_R8,
    UC_ARM_REG_R9,UC_ARM_REG_R10,UC_ARM_REG_R11,UC_ARM_REG_R12,UC_ARM_REG_SP,UC_ARM_REG_LR,
    UC_ARM_REG_PC,UC_ARM_REG_CPSR)
from build_si34_boot_display import load_module,guard_image,GUARDS,START,END,FRAME,FRAME_BYTES
from verify_si2_runtime_state import pin
BASE,DECODER,NATIVE,STATE,STOP,SP=0x10000000,0x11810000,0x11b00000,0x115364c8,0x40000000,0x1800f000
REGS=[UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3,UC_ARM_REG_R4,UC_ARM_REG_R5,
      UC_ARM_REG_R6,UC_ARM_REG_R7,UC_ARM_REG_R8,UC_ARM_REG_R9,UC_ARM_REG_R10,UC_ARM_REG_R11,
      UC_ARM_REG_R12,UC_ARM_REG_SP,UC_ARM_REG_LR,UC_ARM_REG_PC]


class Fixture:
    previous=None
    display_abi=1

    def __init__(self,blob,symbols,original):
        if Fixture.previous is not None:Fixture.previous.close()
        Fixture.previous=self
        self.uc=Uc(UC_ARCH_ARM,UC_MODE_ARM);self.uc.ctl_set_cpu_model(UC_CPU_ARM_926)
        self.uc.ctl_set_tcg_buffer_size(4<<20)
        for a,n in [(BASE,32<<20),(0x18000000,65536),(STOP,4096),
                    (0xc0000000,4096),(0x900d0000,4096),(0x900f0000,4096)]:self.uc.mem_map(a,n)
        self.uc.mem_write(0x11534af8,original[0x1534af8:0x1534c34])
        self.uc.mem_write(START,blob);self.symbols=symbols;self.control=0;self.tick=0xe000
        self.calls=[];self.writes=[];self.fatal=False;self.mode='success';self.steps=0
        self.copy_calls=[];self.copy_returns=[];self.copy_cpsrs=[];self.original_return=None;self.post_copy_change=False
        self.cache_clean_addresses=[];self.cache_drains=0
        self.pattern=bytes((i*17+3)&255 for i in range(FRAME_BYTES))
        self.uc.mem_write(DECODER,self.pattern);self.uc.mem_write(FRAME,bytes([0xa7])*FRAME_BYTES)
        self.words(0xc0000000,[0x2531004c,0x110300ef,0x013f3800,0,DECODER,DECODER,0x92d])
        self.words(BASE+0x1000,[1,0,0]);self.words(BASE+0x2000,[0]*8)
        self.hooks=[self.uc.hook_add(UC_HOOK_CODE,self.code),
                    self.uc.hook_add(UC_HOOK_MEM_READ,self.read),
                    self.uc.hook_add(UC_HOOK_MEM_WRITE,self.write)]

    def close(self):
        if self.uc is not None:
            for hook in self.hooks:self.uc.hook_del(hook)
            self.uc=None;self.writes=[];gc.collect()

    def words(self,a,values):self.uc.mem_write(a,struct.pack('<'+'I'*len(values),*values))
    def word(self,a):return struct.unpack('<I',self.uc.mem_read(a,4))[0]
    def state(self):return struct.unpack('<10I',self.uc.mem_read(self.symbols['pnna_state'],40))
    def take(self,control=0x92d,abi=None,animation_frame=11):
        return self.call('pnna_take',DECODER,control,self.display_abi if abi is None else abi,
                         (self.tick<<16)|animation_frame)
    def read(self,uc,access,address,size,value,unused):
        if address==0x900d0024:
            self.tick=(self.tick-32)&65535;self.words(address,[self.tick])
    def write(self,uc,access,address,size,value,unused):self.writes.append((address,size,value))
    def ret(self,value=0):self.uc.reg_write(UC_ARM_REG_R0,value&0xffffffff);self.uc.reg_write(UC_ARM_REG_PC,self.uc.reg_read(UC_ARM_REG_LR))
    def code(self,uc,pc,size,unused):
        self.steps+=1
        if pc==0x11534b20:self.cache_clean_addresses.append(uc.reg_read(UC_ARM_REG_R0))
        if pc==0x11534b34:self.cache_drains+=1
        if pc==0x11534b4c:
            self.copy_calls.append([self.uc.reg_read(r)for r in REGS[:3]])
            self.copy_cpsrs.append(self.uc.reg_read(UC_ARM_REG_CPSR)&0xff)
            self.original_return=self.uc.reg_read(UC_ARM_REG_LR)
        if self.original_return is not None and pc==(self.original_return&~1) and \
                bool(self.uc.reg_read(UC_ARM_REG_CPSR)&0x20)==bool(self.original_return&1):
            destination,source,count=self.copy_calls[-1]
            self.copy_returns.append(dict(result=self.uc.reg_read(UC_ARM_REG_R0),
                destination_zero=not any(self.uc.mem_read(destination,count))))
            self.original_return=None
            if self.post_copy_change:self.words(0xc0000018,[0x12c])
        if pc in (STOP,0x114f9ff0):self.uc.emu_stop();return
        instruction=self.word(pc) if size==4 and not self.uc.reg_read(UC_ARM_REG_CPSR)&0x20 else 0
        if instruction&0xff100f10==0xee100f10:
            destination=(instruction>>12)&15;crn=(instruction>>16)&15
            assert crn in (1,2),hex(instruction)
            self.uc.reg_write(REGS[destination],self.control if crn==1 else 0xa4004000)
            self.uc.reg_write(UC_ARM_REG_PC,pc+4);return
        if pc==0x11534cd8:
            self.fatal=True;self.calls.append('fatal-reset');self.uc.emu_stop();return
        if pc==0x11534e0c:
            assert [self.uc.reg_read(r)for r in REGS[:2]]==[7,0xee]
            self.calls.append('native-panel-sleep');self.ret();return
        if pc==0x115343f0:
            assert [self.uc.reg_read(r)for r in REGS[:2]]==[BASE+0x2000,BASE+0x1000]
            self.calls.append('original-LCD-dispatch')
            if self.mode in ('query','off'):self.ret();return
            assert self.word(0xc0000018)&0x801==0
            if self.mode=='failure':
                self.words(BASE+0x1008,[0xfffffff4]);self.ret();return
            if self.mode=='powered-native-failure':
                self.words(0xc0000010,[NATIVE,NATIVE,0x92d])
                self.words(BASE+0x1008,[0xfffffff4]);self.ret();return
            frame=FRAME if self.mode=='invalid-native-frame' else NATIVE
            self.uc.mem_write(frame,bytes(FRAME_BYTES));self.words(STATE,[1,frame,1,1,0,0,0,0])
            self.words(0xc0000010,[frame,frame,0x92d]);self.words(BASE+0x1008,[0]);self.ret()

    def call(self,name,*args,continuation=False,cpsr=0x600000d3):
        self.uc.reg_write(UC_ARM_REG_CPSR,cpsr);self.uc.reg_write(UC_ARM_REG_SP,SP)
        self.uc.reg_write(UC_ARM_REG_LR,STOP)
        for i,r in enumerate(REGS[4:12]):self.uc.reg_write(r,0xabc00000+i)
        for r,value in zip(REGS,args):self.uc.reg_write(r,value)
        self.writes=[];self.steps=0;self.cache_clean_addresses=[];self.cache_drains=0
        self.uc.emu_start(self.symbols[name],STOP+4,count=3000000)
        if not self.fatal:
            expected_sp=SP-24 if name=='pnna_log_io_hook' else SP
            assert self.uc.reg_read(UC_ARM_REG_SP)==expected_sp
            assert [self.uc.reg_read(r)for r in REGS[4:12]]==list(range(0xabc00000,0xabc00008))
            assert self.uc.reg_read(UC_ARM_REG_PC)==(
                0x114f9ff0 if name=='pnna_log_io_hook' else STOP)
            assert self.uc.reg_read(UC_ARM_REG_CPSR)&0xff==cpsr&0xff
        return self.uc.reg_read(UC_ARM_REG_R0)


def verify(build):
    m,blob,symbols=load_module(build);rows=[];original=Path(m['original']['path']).read_bytes()
    Fixture.display_abi=m.get('ABI',1)
    def record(item):
        rows.append(item);print(json.dumps(dict(case=item['case'],peak_RSS_KiB=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)),flush=True)
    for label,change in [('wrong-ABI',lambda f:None),('D-cache-on',lambda f:setattr(f,'control',4)),
                         ('changed-tail',lambda f:f.words(FRAME,[0])),
                         ('disabled-screen',lambda f:f.words(0xc0000018,[0x12c]))]:
        f=Fixture(blob,symbols,original);change(f);before=bytes(f.uc.mem_read(FRAME,FRAME_BYTES))
        assert f.take(abi=255 if label=='wrong-ABI' else Fixture.display_abi)==0
        assert bytes(f.uc.mem_read(FRAME,FRAME_BYTES))==before and f.state()[0]==0
        assert all(0x18000000<=a<a+n<=0x18010000 for a,n,_ in f.writes)
        record(dict(case=label,result='refused-without-frame-or-state-write',instructions=f.steps))
    if Fixture.display_abi==2:
        f=Fixture(blob,symbols,original);before=bytes(f.uc.mem_read(FRAME,FRAME_BYTES))
        assert f.take(animation_frame=44)==0 and f.state()[0]==0
        assert bytes(f.uc.mem_read(FRAME,FRAME_BYTES))==before
        assert all(0x18000000<=a<a+n<=0x18010000 for a,n,_ in f.writes)
        record(dict(case='invalid-clock-phase',result='refused-before-state-or-frame-write'))
        f=Fixture(blob,symbols,original);initial_tick=f.tick
        assert f.take(animation_frame=41)==1
        assert f.state()[3]==initial_tick and f.word(symbols['pnna_state']+76)==41
        f.control=1;f.tick=(initial_tick-3*1638-211+32)&65535
        f.call('pnna_tick')
        assert f.word(symbols['pnna_state']+76)==0 and f.state()[4]==1
        assert f.state()[3]==((initial_tick-3*1638)&65535)
        prior_clock=f.state()[3]
        f.call('pnna_lcd_dispatch',BASE+0x2000,BASE+0x1000)
        assert f.state()[0]==3 and f.state()[3]==prior_clock
        f.tick=(prior_clock-1638+32)&65535;f.call('pnna_tick')
        assert f.word(symbols['pnna_state']+76)==1 and f.state()[4]==2
        assert f.state()[3]==((prior_clock-1638)&65535)
        record(dict(case='clock-handoff-and-delayed-tick',result='phase-and-fraction-preserved-through-native-takeover',
                    delayed_frames=3,actual_redraws=2))
    for outcome in ('success','failure','invalid-native-frame','changed-controller','powered-native-failure'):
        f=Fixture(blob,symbols,original);assert f.take()==1
        assert bytes(f.uc.mem_read(FRAME,FRAME_BYTES))==f.pattern and f.state()[0]==1
        assert f.word(0xc0000010)==FRAME
        assert all(0x18000000<=a<a+n<=0x18010000 or START<=a<a+n<=END or
                   FRAME<=a<a+n<=FRAME+FRAME_BYTES or a in (0xc0000010,0xc0000014)
                   for a,n,_ in f.writes)
        f.control=1;f.tick=(f.state()[3]-4096)&65535
        f.mode='query';f.words(BASE+0x1000,[1005,0,0])
        f.call('pnna_lcd_dispatch',BASE+0x2000,BASE+0x1000)
        assert f.state()[0]==1 and f.word(0xc0000018)==0x92d
        assert bytes(f.uc.mem_read(FRAME,FRAME_BYTES))==f.pattern
        assert f.calls==['original-LCD-dispatch']
        f.calls=[];f.words(BASE+0x1000,[1,0,0])
        f.call('pnna_log_io_hook',0,1,2,3)
        assert f.state()[4]==1 and f.state()[5]==1
        assert [f.uc.reg_read(r)for r in REGS[:4]]==[0,1,2,3]
        prior=bytes(f.uc.mem_read(FRAME,FRAME_BYTES))
        if outcome=='changed-controller':f.words(0xc0000010,[NATIVE,NATIVE])
        f.mode=outcome;f.call('pnna_lcd_dispatch',BASE+0x2000,BASE+0x1000)
        if outcome in ('invalid-native-frame','changed-controller','powered-native-failure'):
            assert f.fatal
            record(dict(case=outcome,result='fatal-reset-boundary-no-clear-of-live-temporary-frame'))
            continue
        assert not f.fatal and f.calls==['native-panel-sleep','original-LCD-dispatch']
        assert bytes(f.uc.mem_read(FRAME,FRAME_BYTES))==bytes([0xa7])*FRAME_BYTES
        assert f.state()[8]==1
        if outcome=='failure':
            assert f.state()[0]==4 and f.state()[1]==0 and f.word(0xc0000018)&0x801==0
        else:
            assert f.state()[0]==3 and f.state()[1]==NATIVE and f.state()[6]==1
            assert bytes(f.uc.mem_read(NATIVE,FRAME_BYTES))==prior
            f.mode='query';f.words(BASE+0x1000,[1005,0,0])
            f.call('pnna_lcd_dispatch',BASE+0x2000,BASE+0x1000);assert f.state()[0]==3
            f.call('pnna_display_copy_hook',BASE+0x4000,BASE+0x5000,16,continuation=True)
            assert f.state()[0]==3
            f.call('pnna_display_copy_hook',NATIVE,BASE+0x5000,16,continuation=True)
            assert f.state()[0]==4 and f.state()[1]==0 and f.state()[7]==1
            assert f.copy_calls==[[BASE+0x4000,BASE+0x5000,16],[NATIVE,BASE+0x5000,16]]
        f.call('pnna_tick');assert all(0x18000000<=a<a+n<=0x18010000 for a,n,_ in f.writes)
        record(dict(case=outcome,result='original-LCD-result-preserved-and-temporary-released',
                         state=list(f.state()),AAPCS_preserved=True,no_draw_after_release=True,
                         first_query_retains_temporary_owner=True))
    for label,control,timing_change in [('VCOMP-IRQ-enable',0x392d,False),
                                          ('partial-VCOMP',0x192d,False),
                                          ('pixel-format-change',0x382d,False),
                                          ('timing-porch-change',0x392d,True)]:
        f=Fixture(blob,symbols,original);assert f.take()==1
        f.control=1;f.call('pnna_lcd_dispatch',BASE+0x2000,BASE+0x1000)
        f.words(0xc0000018,[control])
        if timing_change:f.words(0xc0000000,[f.word(0xc0000000)^0x10000])
        f.mode='query';f.words(BASE+0x1000,[1005,0,0])
        f.call('pnna_lcd_dispatch',BASE+0x2000,BASE+0x1000)
        accepted=label=='VCOMP-IRQ-enable'
        assert f.state()[0]==(3 if accepted else 4)
        assert f.state()[2]==(0x392d if accepted else 0x92d)
        assert f.word(symbols['pnna_state']+56)==(1 if accepted else 0)
        if accepted:
            f.tick=(f.state()[3]-4096)&65535;f.call('pnna_tick')
            assert f.state()[4]==1 and f.state()[5]==1
            f.words(0xc0000018,[0x92d]);f.call('pnna_lcd_dispatch',BASE+0x2000,BASE+0x1000)
            assert f.state()[0]==4 and f.state()[9]==2
        record(dict(case=label,accepted=accepted,exact_timing_and_other_control_bits_required=True,
                         reverse_VCOMP_transition_rejected=accepted))
    source=0x11b40000
    for label in ('blank-then-content','unknown-source','partial-copy','overlap','unknown-context','native-context-change','null-source','post-copy-controller-change'):
        f=Fixture(blob,symbols,original);assert f.take()==1
        f.control=1;f.call('pnna_lcd_dispatch',BASE+0x2000,BASE+0x1000)
        f.words(0x113cc344,[0x113cc348]);f.words(0x113cc34c,[source]);f.words(0x113cc354,[FRAME_BYTES])
        f.uc.mem_write(source,bytes(FRAME_BYTES));f.words(0xc0000018,[0x392d])
        actual_source=source+4 if label=='unknown-source' else NATIVE if label=='overlap' else 0 if label=='null-source' else source
        count=16 if label=='partial-copy' else FRAME_BYTES
        if label=='unknown-context':f.words(0x113cc344,[0])
        if label=='native-context-change':f.control=0
        if label=='overlap':f.words(0x113cc34c,[NATIVE])
        if label=='post-copy-controller-change':f.post_copy_change=True
        if label=='blank-then-content':
            f.tick=(f.state()[3]-4096)&65535;f.call('pnna_tick')
            assert f.state()[4]==1
            pulse_before=b''.join(bytes(f.uc.mem_read(NATIVE+(y*320+79)*2,160*2))
                                  for y in range(120,127))
            frame_before=bytes(f.uc.mem_read(NATIVE,FRAME_BYTES))
        expected_result=0xffffffea if label=='null-source' else 0
        assert f.call('pnna_display_copy_hook',NATIVE,actual_source,count)==expected_result
        preserve=label in ('blank-then-content','post-copy-controller-change')
        assert f.copy_calls==[[NATIVE,NATIVE if preserve else actual_source,count]] and f.copy_returns[-1]['result']==expected_result
        if preserve:
            assert f.cache_clean_addresses==list(range(NATIVE,NATIVE+FRAME_BYTES,32)) and f.cache_drains==1
            assert not any(NATIVE<=a<NATIVE+FRAME_BYTES or source<=a<source+FRAME_BYTES for a,n,v in f.writes)
        blank=f.word(symbols['pnna_state']+60);redraw=f.word(symbols['pnna_state']+64)
        if label=='blank-then-content':
            assert f.state()[0]==3 and blank==1 and redraw==0 and not f.copy_returns[-1]['destination_zero']
            assert bytes(f.uc.mem_read(NATIVE,FRAME_BYTES))==frame_before
            pulse_after=b''.join(bytes(f.uc.mem_read(NATIVE+(y*320+79)*2,160*2))
                                 for y in range(120,127))
            assert pulse_after==pulse_before and f.state()[4]==1
            assert any(f.uc.mem_read(NATIVE,FRAME_BYTES)) and not any(f.uc.mem_read(source,FRAME_BYTES))
            f.words(source+FRAME_BYTES-4,[0x12345678])
            assert f.call('pnna_display_copy_hook',NATIVE,source,FRAME_BYTES)==0
            assert f.state()[0]==4 and f.state()[7]==1 and f.word(symbols['pnna_state']+68)==1
            assert bytes(f.uc.mem_read(NATIVE,FRAME_BYTES))==bytes(f.uc.mem_read(source,FRAME_BYTES))
            f.uc.mem_write(source,bytes(FRAME_BYTES))
            assert f.call('pnna_display_copy_hook',NATIVE,source,FRAME_BYTES)==0
            assert not any(f.uc.mem_read(NATIVE,FRAME_BYTES)) and f.word(symbols['pnna_state']+64)==0
        else:
            assert f.state()[0]==4 and f.state()[7]==1 and redraw==0
            assert blank==(1 if label=='post-copy-controller-change' else 0)
            assert f.word(symbols['pnna_state']+68)==0
        record(dict(case=label,original_copy_executed_as_ARM=True,original_copy_returns=f.copy_returns,
                         blank_copies=blank,blank_redraws=redraw,phase=f.state()[0],
                         original_self_copy_preserves_owned_blank=preserve,
                         exact_original_cache_clean_and_drain=preserve,
                         no_frontbuffer_store_on_owned_blank=preserve,
                         whole_owned_frame_preserved=label=='blank-then-content',
                         no_source_modification=True,first_nonzero_last_word_detected=label=='blank-then-content'))
    for entry_control in (0x13,0x53,0x93,0xd3):
        f=Fixture(blob,symbols,original);assert f.take()==1
        f.control=1;f.call('pnna_lcd_dispatch',BASE+0x2000,BASE+0x1000)
        f.words(0x113cc344,[0x113cc348]);f.words(0x113cc34c,[source]);f.words(0x113cc354,[FRAME_BYTES])
        f.uc.mem_write(source,bytes(FRAME_BYTES));f.words(0xc0000018,[0x392d])
        cpsr=0x60000000|entry_control
        # Unrelated original copies retain the caller's control state even
        # while the animation still owns the LCD frame.
        assert f.call('pnna_display_copy_hook',BASE+0x4000,BASE+0x5000,16,cpsr=cpsr)==0
        assert f.copy_cpsrs[-1]==entry_control and f.state()[0]==3
        # Only the verified zero initialization self-copy masks interrupts.
        assert f.call('pnna_display_copy_hook',NATIVE,source,FRAME_BYTES,cpsr=cpsr)==0
        assert f.copy_cpsrs[-1]==0xd3 and f.state()[0]==3
        f.words(source+FRAME_BYTES-4,[0x12345678])
        assert f.call('pnna_display_copy_hook',NATIVE,source,FRAME_BYTES,cpsr=cpsr)==0
        assert f.copy_cpsrs[-1]==entry_control and f.state()[0]==4
        before=bytes(f.uc.mem_read(symbols['pnna_state'],76))
        assert f.call('pnna_display_copy_hook',NATIVE,source,FRAME_BYTES,cpsr=cpsr)==0
        assert f.copy_cpsrs[-1]==entry_control
        assert bytes(f.uc.mem_read(symbols['pnna_state'],76))==before
        assert not any(0x90000000<=a<0x90100000 or 0xc0000000<=a<0xc0001000
                       for a,n,value in f.writes)
        record(dict(case='copy-caller-control-'+hex(entry_control),
                    original_copy_control_states=f.copy_cpsrs,
                    only_zero_initialization_copy_masked=True,
                    released_copy_no_state_or_MMIO_write=True,
                    caller_control_preserved_at_return=True))
    f=Fixture(blob,symbols,original);assert f.take()==1
    f.control=1;f.mode='off'  ;f.words(BASE+0x1000,[7,0,0])
    f.call('pnna_lcd_dispatch',BASE+0x2000,BASE+0x1000)
    assert f.state()[0]==4 and f.word(0xc0000018)&0x801==0
    assert bytes(f.uc.mem_read(FRAME,FRAME_BYTES))==bytes([0xa7])*FRAME_BYTES
    assert f.calls==['native-panel-sleep','original-LCD-dispatch']
    record(dict(case='off-before-native-on',result='stops-and-releases-before-original-off'))
    if m.get('startup_error_display'):
        for owner in ('temporary','native'):
            for control in (0x92d,0x82d):
                f=Fixture(blob,symbols,original)
                f.words(0xc0000018,[control]);assert f.take(control=control)==1
                f.control=1
                if owner=='native':
                    f.call('pnna_lcd_dispatch',BASE+0x2000,BASE+0x1000)
                    # The explicit fixture controls the native LCD result;
                    # both supported pixel formats retain the same owner.
                    f.words(0xc0000018,[control]);f.words(symbols['pnna_state']+8,[control])
                frame=f.state()[1];before=bytes(f.uc.mem_read(frame,FRAME_BYTES))
                assert f.call('pnna_error',0xffffe88a)==1
                after=bytes(f.uc.mem_read(frame,FRAME_BYTES));assert before!=after
                assert f.state()[9]==0x80000000
                permitted=set()
                for y in (*range(120,127),*range(134,170)):
                    for x in (range(320) if 134<=y<147 else range(79,239)):
                        permitted.update(((y*320+x)*2,(y*320+x)*2+1))
                assert all(i in permitted for i,(a,b) in enumerate(zip(before,after)) if a!=b)
                assert any(after[(136*320+118)*2:(143*320+201)*2])
                expected_red=0xb904 if control&0x100 else 0x2117
                assert f.word(frame+(120*320+79)*2)==expected_red|(expected_red<<16)
                f.tick=(f.state()[3]-8192)&65535;f.call('pnna_tick')
                assert bytes(f.uc.mem_read(frame,FRAME_BYTES))==after
                assert f.state()[4]==f.state()[5]==0
                if owner=='native':
                    source=0x11b40000;f.uc.mem_write(source,bytes([0x55])*FRAME_BYTES)
                    assert f.call('pnna_display_copy_hook',frame,source,FRAME_BYTES)==0
                    assert f.state()[0]==4 and f.state()[9]==6
                    assert bytes(f.uc.mem_read(frame,FRAME_BYTES))==bytes([0x55])*FRAME_BYTES
                    assert f.call('pnna_error',0xffffe88a)==0
                    assert bytes(f.uc.mem_read(frame,FRAME_BYTES))==bytes([0x55])*FRAME_BYTES
                record(dict(case='fatal-owned-'+owner+'-'+hex(control),error_code=0xffffe88a,
                    region_only=True,normal_animation_stopped=True,no_new_buffer=True,
                    original_UI_copy_can_relinquish_owner=owner=='native'))
        for refusal in ('zero','no-native-context','unknown-frame','released'):
            f=Fixture(blob,symbols,original);assert f.take()==1
            f.control=1
            if refusal=='no-native-context':f.control=0
            if refusal=='unknown-frame':f.words(0xc0000010,[NATIVE,NATIVE])
            if refusal=='released':f.words(symbols['pnna_state'],[4])
            before=bytes(f.uc.mem_read(FRAME,FRAME_BYTES));state=bytes(f.uc.mem_read(symbols['pnna_state'],76))
            assert f.call('pnna_error',0 if refusal=='zero' else 0xffffe88a)==0
            assert bytes(f.uc.mem_read(FRAME,FRAME_BYTES))==before
            assert bytes(f.uc.mem_read(symbols['pnna_state'],76))==state
            record(dict(case='fatal-refused-'+refusal,frame_and_state_unchanged=True))
    f.close();Fixture.previous=None
    negative_guards=[]
    for patched in (False,True):
        image=bytearray(original)
        if patched:
            for row in m['patches']:image[row['address']-BASE:row['address']-BASE+4]=bytes.fromhex(row['after'])
        guard_image(image,original,m['patches'],patched)
        for lo,hi in GUARDS:
            candidate=bytearray(image);candidate[lo-BASE]^=1
            try:guard_image(candidate,original,m['patches'],patched)
            except ValueError:negative_guards.append(dict(start=lo,end=hi,patched=patched,rejected=True))
            else:raise AssertionError('original contract mutation accepted')
    return dict(schema='si34-native-display-owner-ARM-boundary/1',passed=True,build=pin(build),
                tool=pin(__file__),cases=rows,peak_RSS_KiB=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
                engine_disposed_between_cases=True,negative_original_guards=negative_guards,CP15_reads='explicit ownership-contract values at actual MRC instructions',
                original_OS_and_panel_callbacks_executed=False,physical_display_qualified=False,
                ownership_and_memory_loops_executed_as_ARM=True,
                instruction_set='ARM native entries and original copy; ARM/Thumb-1 helpers',
                original_copy_and_cache_clean_executed_as_ARM=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--build',type=Path,required=True)
    p.add_argument('--output',type=Path,required=True);a=p.parse_args();r=verify(a.build)
    with a.output.open('x')as f:json.dump(r,f,indent=2);f.write('\n')
    print(json.dumps(pin(a.output)))
