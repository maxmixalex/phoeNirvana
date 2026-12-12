#!/usr/bin/env python3
"""Run actual gateway/display ARM around an explicit resident-service fixture.

CP15 registers and the private service return are modeled boundaries. The
compiled context-switch, mailbox/bounce handling, IRQ restoration and existing
display-owner checks execute normally. This is not a filesystem or LCD test.
"""
import argparse
import gc
import hashlib
import io
import json
from pathlib import Path
import struct

from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_HOOK_CODE, UC_HOOK_MEM_WRITE
from unicorn.arm_const import (UC_CPU_ARM_926, UC_ARM_REG_R0, UC_ARM_REG_R1,
    UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6,
    UC_ARM_REG_R7, UC_ARM_REG_R8, UC_ARM_REG_R9, UC_ARM_REG_R10, UC_ARM_REG_R11,
    UC_ARM_REG_R12, UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_CPSR)
from build_si3_runtime import pin, verify_gateway_boot_progress
from build_si34_boot_display import load_module

BASE, GATE, LIMIT = 0x10000000, 0x11538000, 0x1153c000
STACK, STOP, BUFFER, FRAME = 0x1800f000, 0x40000000, 0x11900003, 0x11b00000
REGS = [UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3,
        UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7,
        UC_ARM_REG_R8, UC_ARM_REG_R9, UC_ARM_REG_R10, UC_ARM_REG_R11,
        UC_ARM_REG_R12, UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC]
STATE_NAMES = ('pnsg_calls', 'pnsg_ready', 'pnsg_busy', 'pnsg_fault',
               'pnsg_closed', 'pnsg_last_op', 'pnsg_last_lba', 'sequence')


def symbols(path):
    elf = ELFFile(io.BytesIO(Path(path).read_bytes()))
    return {s.name:s['st_value'] for s in elf.get_section_by_name('.symtab').iter_symbols()}


class Machine:
    def __init__(self, runtime, display, case):
        self.runtime, self.case = runtime, case
        self.s = symbols(runtime['elf']['path'])
        dm, db, self.ds = display
        self.uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        self.uc.ctl_set_cpu_model(UC_CPU_ARM_926)
        self.uc.ctl_set_tcg_buffer_size(2 << 20)
        for a, n in ((BASE, 32 << 20), (0x18000000, 65536), (STOP, 4096),
                     (0xc0000000, 4096), (0x900d0000, 4096)):
            self.uc.mem_map(a, n)
        image = Path(runtime['model_image']['path']).read_bytes()
        self.uc.mem_write(GATE, image[GATE-BASE:LIMIT-BASE])
        self.uc.mem_write(dm['module_start'], db)
        self.uc.mem_write(0x18000000, bytes([0x6d])*65536)
        self.uc.mem_write(FRAME, bytes([0x5a])*153600)
        self.pattern = bytes((i*17+3)&255 for i in range(8192))
        self.uc.mem_write(BUFFER, self.pattern)
        self.uc.mem_write(self.s['pnsg_payload'], bytes([0x97])*8192)
        self.cpsr = case.get('cpsr', 0xa0000013)
        self.cp15 = {1:case.get('control', 0x1005),
                     2:case.get('ttbr', 0xa4004000), 3:0x55555555}
        self.original_cp15 = dict(self.cp15)
        timing = [0x2531004c, 0x110300ef, 0x013f3800, 0]
        self.words(0xc0000000, timing+[FRAME, FRAME, 0x92d])
        state = [case.get('phase', 3), FRAME, 0x92d, 0xe000, 0, 0,
                 1, 0, 1, case.get('reason', 0), *timing, 0, 0, 0, 0, 0, 11]
        self.words(self.ds['pnna_state'], state)
        self.words(0x900d0024, [0xe000-3276])
        self.words(self.s['pnsg_ready'], [case.get('ready', 1)])
        for name in ('busy', 'fault', 'closed'):
            self.words(self.s['pnsg_'+name], [case.get(name, 0)])
        if case.get('bad_config'):self.words(self.s['pnsg_config'], [0])
        if case.get('exhausted'):self.words(self.s['sequence'], [0xffffffff])
        if case.get('wrong_frame'):self.words(0xc0000010, [FRAME+8])
        if case.get('wrong_control'):self.words(0xc0000018, [0x12c])
        if case.get('wrong_timing'):self.words(0xc0000000, [timing[0]^0x10000])
        self.display_before = bytes(self.uc.mem_read(self.ds['pnna_state'], 80))
        self.frame_before = bytes(self.uc.mem_read(FRAME, 153600))
        self.steps, self.ticks, self.entries, self.writes = 0, [], [], []
        self.native_stack_low = STACK
        self.uc.hook_add(UC_HOOK_CODE, self.code)
        self.uc.hook_add(UC_HOOK_MEM_WRITE, self.write)

    def words(self, a, values):
        self.uc.mem_write(a, struct.pack('<'+'I'*len(values), *(v&0xffffffff for v in values)))

    def word(self, a):return struct.unpack('<I', self.uc.mem_read(a, 4))[0]

    def write(self, uc, access, a, n, value, unused):self.writes.append((a, n))

    def code(self, uc, pc, size, unused):
        self.steps += 1
        sp = uc.reg_read(UC_ARM_REG_SP)
        if 0x18000000 <= sp <= STACK:self.native_stack_low = min(self.native_stack_low, sp)
        if pc == STOP:uc.emu_stop();return
        if 0x116d5000 <= pc < 0x116d6800:
            assert self.cp15[1]&1 and self.cp15[2]&0xffffc000 == 0xa4004000, \
                'native-only display code fetched under a foreign address space'
        if pc == self.ds['pnna_tick']:
            assert self.word(self.s['pnsg_busy']) == 0
            assert self.cp15 == self.original_cp15
            assert 0x18000000 <= uc.reg_read(UC_ARM_REG_SP) < STACK
            assert uc.reg_read(UC_ARM_REG_CPSR)&0xff == self.cpsr&0xff
            self.ticks.append(dict(ttbr=self.cp15[2], stack=uc.reg_read(UC_ARM_REG_SP),
                                   CPSR_control=uc.reg_read(UC_ARM_REG_CPSR)&0xff))
        if size == 4 and not uc.reg_read(UC_ARM_REG_CPSR)&0x20:
            instruction = self.word(pc)
            if instruction&0x0f000f10 == 0x0e000f10:
                crn, rd = (instruction>>16)&15, (instruction>>12)&15
                if instruction&0x00100000:
                    if rd == 15:
                        assert crn == 7  # Original cache-maintenance completion loop.
                        cpsr = uc.reg_read(UC_ARM_REG_CPSR)
                        uc.reg_write(UC_ARM_REG_CPSR, (cpsr&0x0fffffff)|0x40000000)
                    else:
                        assert crn in self.cp15
                        uc.reg_write(REGS[rd], self.cp15[crn])
                elif crn in self.cp15:self.cp15[crn] = uc.reg_read(REGS[rd])
                else:assert crn in (7, 8)
                uc.reg_write(UC_ARM_REG_PC, pc+4);return
        if pc == self.runtime['service_symbols']['pnr_service_entry']:
            assert self.cp15[2] == self.runtime['private_ttbr']
            assert uc.reg_read(UC_ARM_REG_SP) == 0x11100000
            assert uc.reg_read(UC_ARM_REG_CPSR)&0xc0 == 0xc0
            assert self.word(self.s['pnsg_busy']) == 1
            request = uc.reg_read(UC_ARM_REG_R0)
            assert request == self.s['pnsg_request']
            op, count = self.word(request+8), self.word(request+20)
            status = self.case.get('status', 0) if op != 5 else self.case.get('init_status', 0)
            result = self.case.get('service_result', 0) if op != 5 else self.case.get('init_result', 0)
            if op == 1:
                self.uc.mem_write(self.s['pnsg_payload'], self.pattern[:count*2048])
            if op == 2:
                assert bytes(self.uc.mem_read(self.s['pnsg_payload'], count*2048)) == self.pattern[:count*2048]
            completed = count if op in (1, 2) else 0
            if self.case.get('short') and completed:completed -= 1
            self.words(request+32, [status, completed])
            self.entries.append(dict(op=op, count=count, status=status, result=result))
            uc.reg_write(UC_ARM_REG_R0, result&0xffffffff)
            uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))

    def run(self):
        uc, c = self.uc, self.case
        uc.reg_write(UC_ARM_REG_CPSR, self.cpsr)
        uc.reg_write(UC_ARM_REG_SP, STACK);uc.reg_write(UC_ARM_REG_LR, STOP)
        for i, r in enumerate(REGS[4:12]):uc.reg_write(r, 0xabcd1000+i)
        op = c.get('op', 1);count = c.get('count', 4 if op <= 2 else 0)
        buffer = c.get('buffer', BUFFER if op <= 2 else 0)
        self.words(STACK, [count])
        for r, v in zip(REGS[:4], (0, op, c.get('lba', 7 if op <= 2 else 0), buffer)):
            uc.reg_write(r, v)
        uc.emu_start(self.s['pnsi_resident_transfer'], STOP+4, count=500000)
        assert uc.reg_read(UC_ARM_REG_PC) == STOP
        assert uc.reg_read(UC_ARM_REG_SP) == STACK
        assert uc.reg_read(UC_ARM_REG_CPSR)&0xff == self.cpsr&0xff
        assert [uc.reg_read(r) for r in REGS[4:12]] == list(range(0xabcd1000, 0xabcd1008))
        assert self.cp15 == self.original_cp15
        assert bytes(uc.mem_read(0x18000000, 4096)) == bytes([0x6d])*4096
        display_after = bytes(uc.mem_read(self.ds['pnna_state'], 80))
        frame_after = bytes(uc.mem_read(FRAME, 153600))
        requests = list(struct.unpack('<10I', uc.mem_read(self.s['pnsg_request'], 40)))
        if requests[6]:assert requests[6] == self.s['pnsg_payload'];requests[6] = 1
        data = dict(result=uc.reg_read(UC_ARM_REG_R0), entries=self.entries, request=requests,
                    state={name:self.word(self.s[name]) for name in STATE_NAMES},
                    buffer_sha256=hashlib.sha256(uc.mem_read(BUFFER, 8192)).hexdigest(),
                    payload_sha256=hashlib.sha256(uc.mem_read(self.s['pnsg_payload'], 8192)).hexdigest())
        changed = frame_after != self.frame_before
        for a, n in self.writes:
            if FRAME <= a < FRAME+153600:
                offset = a-FRAME;row, column = divmod(offset, 640)
                assert 120 <= row < 127 and 158 <= column and column+n <= 478
        result = dict(comparable=data, ticks=self.ticks, frame_changed=changed,
                      display_changed=display_after != self.display_before, instructions=self.steps,
                      native_stack_bytes=STACK-self.native_stack_low)
        self.uc = None;gc.collect();return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ('baseline-runtime', 'candidate-runtime', 'display-module', 'output'):
        p.add_argument('--'+name, type=Path, required=True)
    a = p.parse_args()
    baseline = json.loads(a.baseline_runtime.read_text())
    candidate = json.loads(a.candidate_runtime.read_text())
    display = load_module(a.display_module)
    verify_gateway_boot_progress(candidate, Path(candidate['model_image']['path']).read_bytes(), prefix=True)
    assert candidate['gateway_boot_progress']['manifest'] == pin(a.display_module)
    cases = [dict(name='cold-read', ready=0), dict(name='read', count=1),
             dict(name='write', op=2), dict(name='sync', op=3), dict(name='status', op=4),
             dict(name='IRQs-masked', cpsr=0x600000d3), dict(name='FIQ-only-masked', cpsr=0x60000053),
             dict(name='user-mode', cpsr=0x60000010), dict(name='bad-config', bad_config=True),
             dict(name='busy', busy=1), dict(name='fault', fault=1), dict(name='closed', closed=1),
             dict(name='bad-operation', op=0), dict(name='null-buffer', buffer=0),
             dict(name='empty-read', count=0), dict(name='oversized-read', count=5),
             dict(name='sector-overflow', lba=8191), dict(name='sequence-exhausted', exhausted=True),
             dict(name='private-error', service_result=-7), dict(name='status-error', status=-9),
             dict(name='partial-completion', short=True), dict(name='private-busy', service_result=-6103, status=-6103),
             dict(name='init-error', ready=0, init_result=-5),
             dict(name='temporary-owner', phase=1), dict(name='released-owner', phase=4),
             dict(name='cold-owner', phase=0), dict(name='error-owner', reason=0x80000000),
             dict(name='foreign-TTBR', ttbr=0x1153c000), dict(name='MMU-off', control=0),
             dict(name='wrong-frame', wrong_frame=True), dict(name='wrong-control', wrong_control=True),
             dict(name='wrong-timing', wrong_timing=True)]
    rows = []
    invalid_owners = {'released-owner', 'cold-owner', 'error-owner', 'foreign-TTBR',
                      'MMU-off', 'wrong-frame', 'wrong-control', 'wrong-timing'}
    for case in cases:
        old = Machine(baseline, display, case).run()
        new = Machine(candidate, display, case).run()
        assert old['comparable'] == new['comparable'], case['name']
        assert not old['ticks'] and not old['frame_changed'] and not old['display_changed']
        native = case.get('control', 0x1005)&1 and case.get('ttbr', 0xa4004000)&0xffffc000 == 0xa4004000
        call = new['comparable']['result'] == 0 and 1 <= case.get('op', 1) <= 3 and native
        assert len(new['ticks']) == int(call), case['name']
        draw = call and case['name'] not in invalid_owners
        assert new['frame_changed'] == draw and new['display_changed'] == draw, case['name']
        rows.append(dict(case=case, callback_count=len(new['ticks']), actual_tick_contexts=new['ticks'],
                         drawing=draw, return_mailbox_payload_state_matches_baseline=True,
                         callee_saved_SP_CP15_IRQ_policy_preserved=True,
                         baseline_instructions=old['instructions'], candidate_instructions=new['instructions'],
                         baseline_native_stack_bytes=old['native_stack_bytes'],
                         candidate_native_stack_bytes=new['native_stack_bytes']))
        print(case['name']+' PASS', flush=True)
    result = dict(schema='si34-gateway-native-return-progress-arm/1', passed=True, cases=rows,
                  baseline=pin(a.baseline_runtime), candidate=pin(a.candidate_runtime),
                  baseline_gateway=baseline['elf'], candidate_gateway=candidate['elf'],
                  display=pin(a.display_module), tool=pin(__file__),
                  external_boundaries=['CP15 register/cache operations explicitly modeled',
                                       'private service entry returns controlled status and payload',
                                       'LCD registers and timer values are fixture inputs'],
                  filesystem_or_physical_LCD_qualification=False)
    a.output.write_text(json.dumps(result, indent=2)+'\n')
    print(json.dumps(dict(output=pin(a.output), passed=len(rows))))


if __name__ == '__main__':main()
