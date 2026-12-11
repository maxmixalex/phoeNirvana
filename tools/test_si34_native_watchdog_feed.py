#!/usr/bin/env python3
"""Call the original feed/clock/divide ARM on a copied natural-stop context.

This is an isolated API component, never a continuation of the stopped model.
Original SP805/scheduler/IRQ C code supplies MMIO. Original ARM services are
not stubbed. Clock experiments and return sentinel are explicit fixture state;
source SNP/NAND and guest FS readiness are never changed.
"""
import argparse
import ctypes
import gzip
import hashlib
import json
from pathlib import Path
import struct
import subprocess
from elftools.elf.elffile import ELFFile
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_ARM,UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE
from unicorn.arm_const import UC_ARM_REG_R0,UC_ARM_REG_PC,UC_ARM_REG_SP,UC_ARM_REG_LR,UC_ARM_REG_CPSR
from si34_native_return_observe import native_locale
from si34_usb_cable_profile import pin,ROOT
from validate_si34_usb_cable_model import check,exact
from verify_si2_runtime_state import Snapshot
from audit_si34_power_paths import CM24,code

FEED=0x10338ee4;STOP=0xfff00000;WD=0x90060000;CLOCK=0x900b0024
EXEC={'feed':(FEED,0x10338f0c),'clock_query':(0x100022fc,0x10002304),
      'clock_calculation':(0x10000ab0,0x10000b40),'unsigned_division':(0x104f80f8,0x104f81ec)}
CODE={**EXEC,'feed_literals':(0x10338f0c,0x10338f14),'clock_literals':(0x10000b40,0x10000b4c)}
REGS=[UC_ARM_REG_R0+i for i in range(13)]+[UC_ARM_REG_SP,UC_ARM_REG_LR,UC_ARM_REG_PC]


def captured_devices(path,model):
    with Path(model).open('rb')as f:
        e=ELFFile(f);sizes={s.name:s['st_size']for s in e.get_section_by_name('.symtab').iter_symbols()}
    expected=dict(memctl_cx=12,gpio=48,timer=102,fastboot=4096,watchdog=12,rtc=8,pmu=24,sched=152)
    check(all(sizes[n]==v for n,v in expected.items()),'actual model device geometry changed')
    s=Snapshot(path,{'nand':4232,'arm':204,'cpu_events':4})
    offset=s.memory_offset+65*1024*1024+sum(expected[n]for n in ('memctl_cx','gpio','timer','fastboot'))
    s.f.seek(offset);watchdog=list(struct.unpack('<IIBBBx',s.exact(12)));s.skip(8)
    pmu=list(struct.unpack('<6I',s.exact(24)));s.finish()
    with gzip.open(path,'rb')as f:
        f.seek(s.layout['decompressed_bytes']-384-152+120);rates=list(struct.unpack('<6I',f.read(24)))
    check(rates[0]>0 and rates[2]>0 and pmu[4]!=0,'invalid captured clock')
    return dict(watchdog=dict(zip(('load','value','control','RIS','locked'),watchdog)),
        PMU=dict(zip(('clocks_load','wake_mask','disable','disable2','clocks','on_irq_enabled'),pmu)),
        scheduler_rates=rates,ELF_sizes=expected,serialized_watchdog_offset=offset,
        partial_countdown_not_recreated=True)


class ArmFeed:
    def __init__(self,memory,summary,device,lib):
        self.u=Uc(UC_ARCH_ARM,UC_MODE_ARM);self.lib=lib;self.device=device
        self.summary=summary;self.mem=memory;self.steps=0;self.hits={n:0 for n in EXEC};self.io=[];self.writes=[]
        pages=set()
        for lo,hi in CODE.values():pages.update(range(lo&~4095,(hi+4095)&~4095,4096))
        self.sp=summary['registers'][13]
        check(self.sp&7==0,'native stack not 8-byte aligned')
        self.stack_start=(self.sp-128)&~4095
        pages.update(range(self.stack_start,(self.sp+4095)&~4095,4096))
        for a in sorted(pages):self.u.mem_map(a,4096);self.u.mem_write(a,memory.read(a,4096))
        for a in (WD,CLOCK&~4095,STOP):self.u.mem_map(a,4096)
        self.u.mem_write(CLOCK,struct.pack('<I',device['PMU']['clocks']))
        self.u.hook_add(UC_HOOK_CODE,self.instruction)
        self.u.hook_add(UC_HOOK_MEM_READ,self.read)
        self.u.hook_add(UC_HOOK_MEM_WRITE,self.write)

    def instruction(self,u,pc,size,user):
        if pc==STOP:u.emu_stop();return
        name=next((n for n,(lo,hi)in EXEC.items()if lo<=pc<hi),None)
        check(name is not None and size==4,'unexpected executed native callee '+hex(pc))
        self.steps+=1;self.hits[name]+=1;check(self.steps<2000,'native component instruction bound')

    def read(self,u,access,address,size,value,user):
        if address==CLOCK:
            check(size==4,'narrow clock read');self.io.append(dict(kind='read',address=address,value=self.device['PMU']['clocks'],width=size))
        elif WD<=address<WD+4096:
            check(size==4,'narrow watchdog read');v=self.lib.pnwd_read(address)
            self.io.append(dict(kind='read',address=address,value=v,width=size));u.mem_write(address,struct.pack('<I',v))

    def write(self,u,access,address,size,value,user):
        self.writes.append(dict(address=address,value=value,width=size))
        if WD<=address<WD+4096:
            check(size==4 and address in(WD,WD+0xc00),'unexpected native watchdog write')
            self.io.append(dict(kind='write',address=address,value=value,width=size));self.lib.pnwd_write(address,value)
        else:check(self.sp-128<=address and address+size<=self.sp,'write outside original local stack')

    def call(self):
        self.steps=0;self.hits={n:0 for n in EXEC};self.io=[];self.writes=[]
        self.u.reg_write(UC_ARM_REG_CPSR,self.summary['cpsr'])
        for reg,value in zip(REGS,self.summary['registers']):self.u.reg_write(reg,value)
        self.u.reg_write(UC_ARM_REG_LR,STOP)
        self.u.emu_start(FEED,STOP+4,count=2000)
        check(self.u.reg_read(UC_ARM_REG_PC)==STOP,'native feed did not return')
        check(all(self.u.reg_read(REGS[i])==self.summary['registers'][i]for i in range(4,14)),'callee-saved register or stack changed')
        check(self.u.reg_read(UC_ARM_REG_CPSR)&0xdf==self.summary['cpsr']&0xdf,'mode or IRQ/FIQ mask changed')
        check(all(self.hits.values()),'native callee absent')
        expected=[dict(kind='write',address=WD+0xc00,value=0x1acce551,width=4),
            dict(kind='read',address=CLOCK,value=self.device['PMU']['clocks'],width=4),
            dict(kind='write',address=WD,value=self.lib.pnwd_get(0),width=4),
            dict(kind='write',address=WD+0xc00,value=0,width=4)]
        check(self.io==expected,'native MMIO sequence differs')
        return dict(instructions=self.steps,all_original_callee_counts=self.hits,MMIO=self.io,
            local_stack_bytes_touched=max((self.sp-x['address']for x in self.writes if x['address']<WD),default=0),
            no_write_outside_local_stack_or_watchdog=True,CONTROL_written=False,
            callee_saved_registers_and_stack_preserved=True,mode_and_interrupt_mask_preserved=True)


def main():
    a=argparse.ArgumentParser(description=__doc__)
    for n in ('result','raw','model-source','output'):a.add_argument('--'+n,type=Path,required=True)
    p=a.parse_args();out=p.output.resolve();out.mkdir(parents=True,exist_ok=False)
    r=json.loads(p.result.read_text());exact(r['plan']);plan=json.loads(Path(r['plan']['path']).read_text())
    check(r['model_segment_accepted']and r['source_inputs_unchanged']and r['summary']['stop_reason']=='stop-pc',
        'natural stopped diagnostic endpoint required')
    check(not r['guest_registers_or_PC_changed']and not r['physical_hardware'],'parent scope')
    inputs=[pin(p.result),r['plan'],r['paired_state']['snapshot'],plan['inputs']['model'],pin(p.raw),pin(__file__)]
    for x in inputs:exact(x)
    check(pin(p.raw)['sha256']==CM24,'raw CM24 differs');raw=p.raw.read_bytes()
    mem,locale=native_locale(r,raw);native=code(raw,CODE,mem)
    devices=captured_devices(r['paired_state']['snapshot']['path'],plan['inputs']['model']['path'])
    src=p.model_source.resolve();sources=[src/'core-usb-pmu-pl022-v2'/n for n in ('misc.c','schedule.c','interrupt.c','misc.h','schedule.h','interrupt.h','emu.h','cpu.h')]
    pins=[pin(x)for x in sources]+[pin(ROOT/'tests/model/cm24_watchdog_component.c')]
    library=out/'watchdog-model.so';command=['gcc','-std=c11','-O2','-fPIC','-shared','-fvisibility=hidden',
        '-ffunction-sections','-fdata-sections','-DNO_TRANSLATION','-DSUPPORT_LINUX','-I'+str(src),
        str(ROOT/'tests/model/cm24_watchdog_component.c'),'-Wl,--gc-sections','-Wl,-z,defs','-o',str(library)]
    compiled=subprocess.run(command,text=True,capture_output=True)
    (out/'compile.log').write_text(compiled.stdout+compiled.stderr);check(compiled.returncode==0,'model component compile failed')
    lib=ctypes.CDLL(str(library));lib.pnwd_get.restype=lib.pnwd_read.restype=ctypes.c_uint32
    rates=(ctypes.c_uint32*6)(*devices['scheduler_rates']);wd=devices['watchdog']
    init=lambda control=wd['control'],ris=wd['RIS'],locked=wd['locked']:lib.pnwd_init(rates,wd['load'],wd['value'],control,ris,locked)
    state=lambda:dict(zip(('load','control','RIS','locked','cpu_events','seconds','expiry_events','warnings','IRQ_notifications'),[lib.pnwd_get(i)for i in range(9)]))
    cases=[];machine=ArmFeed(mem,r['summary'],devices,lib)
    init();actual_before=state();actual_call=machine.call();actual_after=state()
    check(actual_after['control']==actual_before['control']and actual_after['RIS']==actual_before['RIS']and
        actual_after['locked']==1 and not actual_after['cpu_events'],'captured native call effect differs')
    cases.append(dict(name='captured-natural-stop-state',before=actual_before,call=actual_call,after=actual_after,passed=True))
    for control in range(4):
        for ris in range(2):
            for locked in range(2):
                init(control,ris,locked);before=state();call=machine.call();after=state()
                check(after['control']==control and after['RIS']==ris and after['locked']==1 and
                    after['load']==actual_after['load']and not after['cpu_events'],'fixture mode regression')
                cases.append(dict(name=f'fixture-control{control}-RIS{ris}-lock{locked}',before=before,call=call,after=after,passed=True))
    period_ms=actual_after['load']*1000//devices['scheduler_rates'][2]
    check(actual_after['load']*1000%devices['scheduler_rates'][2]==0 and 1000<=period_ms<=60000,'unbounded fixture period')
    init(3,0,1);machine.call();lib.pnwd_advance_ms(period_ms);first=state()
    check(first['RIS']==1 and first['expiry_events']==1 and first['cpu_events']==0,'first real scheduler period differs')
    lib.pnwd_advance_ms(period_ms);second=state()
    check(second['expiry_events']==2 and second['cpu_events']==lib.pnwd_get(9) and second['warnings']==1,'second real scheduler period not reset')
    cases.append(dict(name='unchanged-model-no-feed-reset-control',period_ms=period_ms,first=first,second=second,passed=True))
    init(3,0,1);calls=[]
    for second_index in range(3*period_ms//1000):
        calls.append(machine.call());lib.pnwd_advance_ms(1000)
        check(state()['control']==3 and state()['RIS']==0 and not state()['cpu_events']and not state()['expiry_events'],'periodic original feed failed')
    cases.append(dict(name='original-ARM-feed-every-one-modeled-second',seconds=3*period_ms//1000,
        calls=calls,final=state(),passed=True))
    check(all(pin(x['path'])==x for x in inputs+pins),'input changed')
    report=dict(schema='si34-original-native-watchdog-feed-component/1',passed=True,cases=len(cases),
        inputs=inputs,source_model_files=pins,compiled_command=command,compile_log=pin(out/'compile.log'),library=pin(library),
        natural_stop_not_resumed=True,raw_instructions=native,captured_devices=devices,results=cases,
        native_nominal_clock_Hz=actual_after['load']//5,actual_model_APB_Hz=devices['scheduler_rates'][2],
        actual_model_period_ms=period_ms,actual_model_two_period_reset_ms=2*period_ms,model_EVENT_RESET_value=lib.pnwd_get(9),
        original_ARM_feed_clock_and_division_executed=True,native_services_stubbed=[],
        original_SP805_scheduler_IRQ_code_executed=True,host_callbacks_only=['trace counters','errors','CPU IRQ notification'],
        modeled_time_fixture_not_whole_system=True,captured_partial_countdown_recreated=False,
        task_scheduler_or_UI_executed=False,FS_ready_published=False,NAND_opened=False,source_inputs_unchanged=True,
        whole_system_fault_terminal_qualified=False,physical_timing_qualified=False)
    (out/'RESULT.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(result=pin(out/'RESULT.json'),passed=True,cases=len(cases),period_ms=period_ms)))


if __name__=='__main__':main()
