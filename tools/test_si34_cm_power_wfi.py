#!/usr/bin/env python3
"""Compile the actual new emu loop and CP15 WFI case with declared wake fixtures.

The scheduler/IRQ/wake input is a component fixture. The independent power
helper suite checks actual PMU state transitions. No guest/NAND is executed.
"""
import argparse,json,re,subprocess
from pathlib import Path
from si34_usb_cable_profile import pin
from test_si34_wfi_idle_model import function,PREAMBLE,DRIVER


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--source-root',type=Path,required=True)
    p.add_argument('--output',type=Path,required=True)
    a=p.parse_args();o=a.output.resolve();o.mkdir(parents=True,exist_ok=False)
    root=a.source_root.resolve();c=root/'core-usb-pmu-pl022-v2'
    emu=(c/'emu.cpp').read_text();cpu=(c/'cpu.cpp').read_text();cp=(c/'coproc.cpp').read_text()
    pre=PREAMBLE.replace('bool debug_wake;', '''bool debug_wake;
bool sleep_blocked,wake_signal,power_input;unsigned completions;
bool pn_cm_sleep_blocks(){return sleep_blocked;}
bool pn_cm_sleep_wake_pending(){return wake_signal;}
void pn_cm_sleep_wfi_completed(){wake_signal=false;++completions;}''')
    pre=pre.replace('        arm.interrupts = wake_lines;', '''        arm.interrupts = wake_lines;
        if(power_input){sleep_blocked=false;wake_signal=true;}''')
    driver=DRIVER.replace('    saved_cpsr = 0;',
        '    saved_cpsr = 0;\n    sleep_blocked=wake_signal=power_input=false;completions=0;')
    extra=r'''
    initialize(0xc0,0xc0,3);sleep_blocked=true;emu_loop(false);
    printf("{\"case\":\"deep_sleep_ignores_unqualified_IRQ_FIQ\",\"passed\":%s}\n",
        ticks==12&&wfi_calls==1&&!next_calls&&(cpu_events&EVENT_WAITING)&&!completions?"true":"false");
    initialize(0xc0,0,5);sleep_blocked=true;power_input=true;emu_loop(false);
    printf("{\"case\":\"deep_ON_wake_without_IRQ\",\"passed\":%s}\n",
        ticks==5&&wfi_calls==1&&next_calls==1&&exception_type<0&&arm.interrupts==0&&
        completions==1&&!wake_signal?"true":"false");
    initialize(0xc0,0,0);wake_signal=true;arm.reg[15]+=4;execute_wfi(0xee070f90);
    printf("{\"case\":\"wake_before_WFI_not_lost\",\"passed\":%s}\n",
        !(cpu_events&EVENT_WAITING)&&arm.reg[15]==WAIT_PC+4&&!wake_signal&&completions==1?"true":"false");
'''
    driver=driver.rsplit('}',1)[0]+extra+'}\n'
    events='\n'.join(re.findall(r'^#define EVENT_.*$',(c/'emu.h').read_text(),re.M))
    wfi=cp[cp.index('        case 0x070080:'):cp.index('        case 0x080005:')]
    flags=cpu[cpu.index('static const constexpr uint8_t exc_flags[]'):cpu.index('void cpu_exception')]
    fragments=[events,pre,function(cpu,'void cpu_int_check()'),function(cpu,'void cpu_reset()'),flags,
        function(cpu,'void cpu_exception(int type)'),
        'void execute_wfi(uint32_t insn){switch(insn & 0xEF00EF){\n'+wfi+'default:assert(false);}}',
        function(emu,'void emu_loop(bool reset)'),driver]
    cpp=o/'fixture.cpp';cpp.write_text('\n'.join(fragments));binary=o/'component'
    cmd=['g++','-std=c++11','-O1','-g','-Wall','-Wextra','-pthread',
        '-fsanitize=address,undefined','-fno-sanitize-recover=all','-I'+str(c),str(cpp),'-o',str(binary)]
    r=subprocess.run(cmd,text=True,capture_output=True);(o/'compile.log').write_text(r.stdout+r.stderr)
    if r.returncode:raise RuntimeError(r.stderr)
    import os
    r=subprocess.run([str(binary)],env={**os.environ,'ASAN_OPTIONS':'detect_leaks=0'},text=True,capture_output=True,check=True)
    (o/'cases.jsonl').write_text(r.stdout);rows=[json.loads(x)for x in r.stdout.splitlines()]
    assert rows[0]['wfi_executions']==1 and rows[0]['waiting']
    assert all(x['passed']for x in rows[1:]),rows
    j=dict(schema='si34-cm-power-WFI-component/1',passed=True,cases=len(rows),results=rows,
        actual_model_functions=['emu_loop','CP15 WFI case','cpu_int_check','cpu_exception','cpu_reset'],
        declared_fixtures=['scheduler','instruction fetch','external IRQ and PMU wake signals'],
        NAND_or_guest_executed=False,command=cmd,sources=[pin(__file__),pin(Path(__file__).with_name('test_si34_wfi_idle_model.py'))]+
        [pin(c/n)for n in ('emu.cpp','coproc.cpp','cpu.cpp','cpu.h','emu.h')],fixture=pin(cpp),binary=pin(binary))
    (o/'RESULT.json').write_text(json.dumps(j,indent=2)+'\n');print(json.dumps(dict(passed=True,cases=len(rows))))
if __name__=='__main__':main()
