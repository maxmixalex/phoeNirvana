#!/usr/bin/env python3
"""Run linked ARM highest-VA stack bounds, with preserved r3 negative control.

The parent66 cases and their explicit CP15/native-call fixtures remain intact.
These two extra fixtures provide a high virtual stack observation while the
emulator's actual test stack stays separate; no guest model or media is run.
"""
import argparse
import json
from pathlib import Path
import struct
from unicorn.arm_const import UC_ARM_REG_CPSR
from test_live_v2 import Machine,run,read_ram,pin,check,RAW_SHA,CONTEXT,TASK,REGS


class HighStack(Machine):
    def __init__(self,ram,elf,hole=False):
        super().__init__(ram,elf)
        self.word(TASK+0x24,0xffff0004);self.word(TASK+0x28,0xfffffff8)
        table=0x11db0000
        self.word(0x10afc000+4095*4,table|0x11)
        for i in range(256):self.word(table+4*i,(0x10000000+i*4096)|0xff2)
        if hole:self.word(table+248*4,0)
    def hook(self,u,pc,size,user):
        if pc==self.symbols['pnl_live_cpu_read']:
            # The exact R0 enum is shared with the frozen parent harness.
            output=u.reg_read(REGS[0])
            values=(u.reg_read(UC_ARM_REG_CPSR),0xfffff800,0x5107f,0x10afc000,3)
            u.mem_write(output,struct.pack('<5I',*values));self.ret(output);return
        super().hook(u,pc,size,user)


def elf_path(build):
    b=json.loads(build.read_text())
    return Path(next(x['path']for x in b['artifacts']if x['path'].endswith('/launcher.elf')))


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('build','negative-control-build','stock-result','raw','output'):
        p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args();parent=json.loads(a.stock_result.read_text());snapshot=Path(parent['paired_state']['snapshot']['path'])
    elf=elf_path(a.build);old_elf=elf_path(a.negative_control_build)
    paths=(a.build,elf,a.negative_control_build,old_elf,a.stock_result,snapshot,a.raw)
    inputs=[pin(x)for x in paths];check(inputs[-1]['sha256']==RAW_SHA,'wrong original3.1 source')
    ram,fmt=read_ram(snapshot,parent['summary']);results=run(ram,elf,a.raw.read_bytes())
    m=HighStack(ram,old_elf);old=m.call('pnl_live_begin',[CONTEXT])
    check(old==-5306 and m.fatal is None,'preserved r3 negative control must reject after wrapped page0')
    check(m.get(CONTEXT+6*4)==0,'negative control must expose wrapped page0, not an unrelated mismatch')
    negative=m.result('r3_high_stack_wrap_reaches_page_zero',old)
    m=HighStack(ram,elf);r=m.call('pnl_live_begin',[CONTEXT])
    check(r==0 and m.fatal is None,'bounded highest-VA page iteration must stop at its last page')
    results.append(m.result('r4_highest_virtual_stack_all_pages_valid',r))
    m=HighStack(ram,elf,hole=True);r=m.call('pnl_live_begin',[CONTEXT])
    check(r==-5306 and m.get(CONTEXT+6*4)==0xffff8000 and m.fatal is None,'interior stack hole must reject')
    check(not any(x['name']=='pnl_live_unmount'for x in m.events),'invalid stack must never enter unmount')
    results.append(m.result('r4_highest_virtual_stack_interior_hole_rejects',r))
    check(inputs==[pin(x)for x in paths],'input changed')
    report=dict(schema='si34-live-VFS-v2-bounded-pages-ARM-tests/1',inputs=inputs,passed=len(results),tests=results,
        negative_control=negative,production_ELF_executed=True,actual_original_unmount_executed=False,
        fixtures=['same explicit native-call/CP15/TCB boundaries as frozen66case parent',
            'highest-VA stack is a CPU-observation and page-table fixture, not an actual switched hardware stack'],
        whole_OS=False,media_read_or_written=False,physical_execution=False,
        tool=pin(Path(__file__)),parent_harness=pin(Path(__file__).with_name('test_live_v2.py')))
    a.output.parent.mkdir(parents=True,exist_ok=True)
    with a.output.open('x')as f:f.write(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(report=pin(a.output),passed=len(results),negative_control_reproduced=True)))


if __name__=='__main__':main()
