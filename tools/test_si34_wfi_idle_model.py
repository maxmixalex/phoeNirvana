#!/usr/bin/env python3
"""Compile the actual model loop/WFI/reset code with a bounded event fixture.

This is a CPU/scheduler component test. The scheduler and instruction fetch are
declared fixtures; no firmware, NAND, snapshot, USB, or physical device runs.
"""
import argparse
import json
from pathlib import Path
import re
import subprocess

from si34_wfi_idle_profile import CORE, corrected_loop, pin, REFERENCE


def function(text, signature):
    start = text.index(signature)
    brace = text.index('{', start)
    depth = 1
    end = brace + 1
    while depth:
        depth += (text[end] == '{') - (text[end] == '}')
        end += 1
    return text[start:end]


PREAMBLE = r'''
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <mutex>
#include "cpu.h"
#define OS_HAS_PAGEFAULT_HANDLER 0
#define emu_setjmp(x) ((void)0)
arm_state arm;
uint32_t cpu_events;
int cycle_count_delta;
bool exiting, emulate_cx2 = false;
uint32_t saved_cpsr;
int ticks, limit_ticks, wake_tick, wfi_calls, next_calls, exception_type;
uint8_t wake_lines;
bool debug_wake;
unsigned cache_flushes, translation_flushes, machine_resets;
static constexpr uint32_t WAIT_PC = 0x1000;
void addr_cache_flush() { ++cache_flushes; }
void flush_translations() { ++translation_flushes; }
void gdbstub_reset() {}
bool pn_phase_require_known() { return true; }
void gui_status_printf(const char *) {}
void emu_reset() { ++machine_resets; cpu_reset(); }
uint32_t get_cpsr() { return arm.cpsr_low28; }
void set_cpsr_full(uint32_t x) { arm.cpsr_low28=x; cpu_int_check(); }
uint32_t *ptr_spsr() { return &saved_cpsr; }
void pn_cpu_exception(int type) { exception_type=type; }
bool pn_stop_cpu_exception(int) { return false; }
void sched_process_pending_events() {
    ++ticks;
    if (ticks == wake_tick) {
        arm.interrupts = wake_lines;
        cpu_int_check();
        if (debug_wake) cpu_events |= EVENT_DEBUG_STEP;
    }
    cycle_count_delta = -100;
    if (ticks >= limit_ticks) exiting = true;
}
void execute_wfi(uint32_t insn);
void cpu_arm_loop() {
    if (arm.reg[15] == WAIT_PC) {
        ++wfi_calls;
        arm.reg[15] += 4; // Actual cpu_arm_loop increments before interpretation.
        ++cycle_count_delta;
        execute_wfi(0xee070f90);
        return;
    }
    if (arm.reg[15] == WAIT_PC + 4) ++next_calls;
    else assert(arm.reg[15] == 0x18 || arm.reg[15] == 0x1c);
    exiting = true;
}
void cpu_thumb_loop() { assert(false && "ARM926 WFI fixture is ARM state"); }
'''

DRIVER = r'''
void initialize(uint8_t mask, uint8_t lines, int wake) {
    std::memset(&arm, 0, sizeof arm);
    arm.reg[15] = WAIT_PC;
    arm.cpsr_low28 = MODE_SVC | mask;
    cpu_events = 0;
    cycle_count_delta = -100;
    ticks = wfi_calls = next_calls = 0;
    limit_ticks = 12;
    wake_tick = wake;
    wake_lines = lines;
    exception_type = -1;
    debug_wake = false;
    saved_cpsr = 0;
}
int main() {
    initialize(0xc0, 0, 0);
    emu_loop(false);
    printf("{\"case\":\"unrelated_scheduler_events\",\"ticks\":%d,\"wfi_executions\":%d,\"waiting\":%s,\"pc\":%u}\n",
           ticks,wfi_calls,(cpu_events & EVENT_WAITING)?"true":"false",arm.reg[15]);
    const uint8_t masks[] = {0,0x40,0x80,0xc0};
    const uint8_t lines[] = {0x40,0x80,0xc0};
    for (uint8_t mask : masks) for (uint8_t raw : lines) {
        initialize(mask,raw,5);
        emu_loop(false);
        int expected = (raw & ~mask & 0x40) ? EX_FIQ :
                       (raw & ~mask & 0x80) ? EX_IRQ : -1;
        bool passed = wfi_calls==1 && ticks==5 && exception_type==expected &&
                      !(cpu_events & EVENT_WAITING) &&
                      (expected<0 ? (arm.reg[15]==WAIT_PC+4 && next_calls==1) :
                                    (arm.reg[14]==WAIT_PC+8 && saved_cpsr==(MODE_SVC|mask)));
        printf("{\"case\":\"irq_fiq_wake\",\"mask\":%u,\"raw_lines\":%u,\"wfi_executions\":%d,\"exception\":%d,\"passed\":%s}\n",
               mask,raw,wfi_calls,exception_type,passed?"true":"false");
    }
    initialize(0xc0,0,5);debug_wake=true;emu_loop(false);
    printf("{\"case\":\"existing_host_debug_step\",\"passed\":%s}\n",
           wfi_calls==1 && next_calls==1 && exception_type<0?"true":"false");
    bool cycles=true;
    for(int i=0;i<32;++i) {
        initialize(0xc0,0x80,2);emu_loop(false);
        cycles &= wfi_calls==1 && next_calls==1 && exception_type<0;
    }
    printf("{\"case\":\"repeated_fixture_cycles\",\"cycles\":32,\"passed\":%s}\n",cycles?"true":"false");
    initialize(0xc0,0,0);
    arm.interrupts=0x80;arm.reg[15]+=4;execute_wfi(0xee070f90);
    printf("{\"case\":\"already_asserted_masked_irq\",\"passed\":%s}\n",
           !(cpu_events&EVENT_WAITING) && arm.reg[15]==WAIT_PC+4?"true":"false");
    // Serialized legacy waiting state retains PC-at-WFI and event bit.
    initialize(0xc0,0x80,3);cpu_events|=EVENT_WAITING;emu_loop(false);
    printf("{\"case\":\"resume_existing_wait_state\",\"passed\":%s}\n",
           wfi_calls==0 && next_calls==1 && ticks==3?"true":"false");
    uint8_t ram[1024], device[128];
    std::memset(ram,0x5a,sizeof ram);std::memset(device,0xa5,sizeof device);
    std::memset(&arm,0xff,sizeof arm);cpu_events=EVENT_WAITING|EVENT_IRQ|EVENT_DEBUG_STEP;
    unsigned before=machine_resets;cpu_reset();
    bool retained=true;
    for(auto x:ram)retained &= x==0x5a;
    for(auto x:device)retained &= x==0xa5;
    printf("{\"case\":\"unchanged_cpu_reset\",\"arm_state_bytes\":%zu,\"passed\":%s}\n",
           sizeof arm,retained && machine_resets==before && arm.reg[15]==0 && arm.interrupts==0 &&
           arm.control==0x50078 && arm.cpsr_low28==0xd3 && cpu_events==EVENT_DEBUG_STEP?"true":"false");
}
'''


def source_fixture(root, corrected):
    core = root / CORE
    emu = (core / 'emu.cpp').read_text()
    cpu = (core / 'cpu.cpp').read_text()
    cp15 = (core / 'coproc.cpp').read_text()
    headers = (core / 'emu.h').read_text()
    events = '\n'.join(re.findall(r'^#define EVENT_.*$', headers, re.M)) + '\n'
    switch_case = cp15[cp15.index('        case 0x070080:'):cp15.index('        case 0x080005:')]
    flags = cpu[cpu.index('static const constexpr uint8_t exc_flags[]'):cpu.index('void cpu_exception')]
    fragments = [events, PREAMBLE, function(cpu, 'void cpu_int_check()'),
                 function(cpu, 'void cpu_reset()'), flags,
                 function(cpu, 'void cpu_exception(int type)'),
                 'void execute_wfi(uint32_t insn) { switch(insn & 0xEF00EF) {\n' +
                 switch_case + 'default: assert(false); } }',
                 function(corrected_loop(emu) if corrected else emu, 'void emu_loop(bool reset)'), DRIVER]
    return '\n'.join(fragments)


def run(root, output):
    output.mkdir(parents=True, exist_ok=False)
    runs = {}
    for name, corrected in [('original', False), ('corrected', True)]:
        cpp = output / (name + '.cpp')
        binary = output / name
        cpp.write_text(source_fixture(root, corrected))
        command = ['g++', '-std=c++11', '-O2', '-Wall', '-Wextra', '-pthread',
                   '-I' + str(root / CORE), str(cpp), '-o', str(binary)]
        compiled = subprocess.run(command, text=True, capture_output=True)
        (output / (name + '.compile.log')).write_text(compiled.stdout + compiled.stderr)
        if compiled.returncode:
            raise RuntimeError(compiled.stderr)
        executed = subprocess.run([str(binary)], text=True, capture_output=True, timeout=10)
        if executed.returncode:
            raise RuntimeError(executed.stderr)
        (output / (name + '.jsonl')).write_text(executed.stdout)
        runs[name] = dict(command=command, fixture=pin(cpp), binary=pin(binary),
                          results=[json.loads(x) for x in executed.stdout.splitlines()])
    old, new = runs['original']['results'], runs['corrected']['results']
    assert old[0]['wfi_executions'] > 1, 'actual old-loop counterexample no longer reproduces'
    assert new[0]['wfi_executions'] == 1 and new[0]['waiting'] and new[0]['pc'] == 0x1000
    assert all(x['passed'] for x in new[1:]), new
    result = dict(schema='si34-wfi-idle-compiled-component-tests/1', passed=True,
                  source_files=[pin(root / CORE / n) for n in
                                ('emu.cpp','coproc.cpp','cpu.cpp','cpu.h','emu.h')],
                  runner=pin(__file__), profile_tool=pin(Path(__file__).with_name('si34_wfi_idle_profile.py')),
                  reference=REFERENCE, tests=len(new), runs=runs,
                  actual_model_functions_compiled=['emu_loop','cpu_int_check','cpu_reset','cpu_exception'],
                  actual_cp15_WFI_case_compiled=True,
                  declared_fixtures=['scheduler events','instruction fetch','CPSR bank helper','host debugger request'],
                  full_interpreter_executed=False, firmware_executed=False,
                  NAND_opened=False, guest_snapshot_opened=False, deep_sleep_qualified=False)
    (output / 'RESULT.json').write_text(json.dumps(result, indent=2) + '\n')
    return result


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--source-root', type=Path, required=True)
    ap.add_argument('--output', type=Path, required=True)
    args = ap.parse_args()
    result = run(args.source_root.resolve(), args.output.resolve())
    print(json.dumps(dict(passed=result['passed'], tests=result['tests'], result=pin(args.output/'RESULT.json'))))


if __name__ == '__main__':
    main()
