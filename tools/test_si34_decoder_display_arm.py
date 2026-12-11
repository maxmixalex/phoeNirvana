#!/usr/bin/env python3
"""Execute compiled SRAM panel/ownership code against explicit MMIO fixtures.

No guest snapshot is changed. Panel/SSP/timer behavior is a declared component
model; the actual C/ARM checks, renderer, loops and native handoff run normally.
"""
import argparse
import io
import json
from pathlib import Path
import struct
import zlib
from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE
from unicorn.arm_const import (UC_CPU_ARM_926, UC_ARM_REG_R0, UC_ARM_REG_R1,
    UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6,
    UC_ARM_REG_R7, UC_ARM_REG_R8, UC_ARM_REG_R9, UC_ARM_REG_R10, UC_ARM_REG_R11,
    UC_ARM_REG_R12, UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_CPSR)
from build_si34_boot_display import load_module, START, FRAME, FRAME_BYTES
from verify_si2_runtime_state import pin

REGS = [UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_R4,
        UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7, UC_ARM_REG_R8, UC_ARM_REG_R9,
        UC_ARM_REG_R10, UC_ARM_REG_R11, UC_ARM_REG_R12, UC_ARM_REG_SP, UC_ARM_REG_LR,
        UC_ARM_REG_PC]
SRAM, STACK, PROFILE = 0xa4000000, 0xa400f000, 0xa400fc20
DECODER, LCD, SSP, STOP = 0x11810000, 0xc0000000, 0x90040000, 0x40000000


class Fixture:
    def __init__(self, elf_bytes, native_blob):
        self.uc = Uc(UC_ARCH_ARM, UC_MODE_ARM); self.uc.ctl_set_cpu_model(UC_CPU_ARM_926)
        self.uc.ctl_set_tcg_buffer_size(4 << 20)
        for a, n in [(0x10000000, 32 << 20), (SRAM, 0x14000), (0x90000000, 0x100000),
                     (LCD, 4096), (STOP, 4096)]: self.uc.mem_map(a, n)
        elf = ELFFile(io.BytesIO(elf_bytes))
        symbols = {s.name: (s['st_value'], s['st_size']) for s in elf.get_section_by_name('.symtab').iter_symbols() if s.name}
        self.symbols = {name: values[0] for name, values in symbols.items()}
        for s in elf.iter_segments():
            if s['p_type'] == 'PT_LOAD': self.uc.mem_write(s['p_vaddr'], s.data())
        start, count = symbols['pn_compressed_sram_main']; callers = []
        for pc in range(start, start+count, 4):
            word = self.word(pc)
            immediate = word & 0xffffff
            if immediate & 0x800000: immediate -= 0x1000000
            if word >> 24 == 0xeb and pc+8+4*immediate == self.symbols['pnda_handoff']: callers.append(pc)
        assert len(callers) == 1
        self.handoff_call = callers[0]
        self.uc.mem_write(START, native_blob); self.uc.mem_write(FRAME, bytes([0xa7])*FRAME_BYTES)
        self.uc.mem_write(DECODER, bytes([0x5a])*FRAME_BYTES)
        p = bytearray(128)
        struct.pack_into('<4I4I2I4HI', p, 0, 0x444c4e50, 1, 128, 7,
                         0x2531004c, 0x110300ef, 0x013f3800, 0, 0x92d, 0x170,
                         320, 240, 16, 1, 2)
        struct.pack_into('<4I', p, 52, 1, 0x22, 2, 0x33)
        struct.pack_into('<3Hh', p, 116, 0x110, 0x1f0, 0x170, 1)
        self.profile = p; self.set_profile()
        self.words(LCD+24, [0x12c]); self.words(0x900b0000, [0x100])
        self.words(0x900b0024, [0x100]); self.words(0x900b0018, [0xa5a5])
        self.words(0x900a0004, [0x1800]); self.words(SSP, [0x7, 0x0, 0, 3, 2, 0xf])
        self.control = 0; self.cpsr = 0xd3; self.tick = 0xf000
        self.timer_stalled = False; self.rx_stalled = False; self.queued = False
        self.reset = False; self.words_sent = []; self.events = []; self.writes = []
        self.steps = 0; self.low_stack = STACK
        self.uc.hook_add(UC_HOOK_CODE, self.code)
        self.uc.hook_add(UC_HOOK_MEM_READ, self.read)
        self.uc.hook_add(UC_HOOK_MEM_WRITE, self.write)

    def words(self, a, values): self.uc.mem_write(a, struct.pack('<'+'I'*len(values), *values))
    def word(self, a): return struct.unpack('<I', self.uc.mem_read(a, 4))[0]
    def set_profile(self):
        struct.pack_into('<I', self.profile, 124, zlib.crc32(self.profile[:124]))
        self.uc.mem_write(PROFILE, bytes(self.profile))
    def read(self, uc, access, a, size, value, unused):
        if a == 0x900d0024:
            if not self.timer_stalled: self.tick = (self.tick-32) & 65535
            self.words(a, [self.tick])
        elif a == SSP+12:
            self.words(a, [3 | (4 if self.queued and self.word(SSP+4)&2 and not self.rx_stalled else 0)])
        elif a == SSP+8: self.queued = False
    def write(self, uc, access, a, size, value, unused):
        self.writes.append((a, size)); self.low_stack = min(self.low_stack, uc.reg_read(UC_ARM_REG_SP))
        if 0x90000000 <= a < 0x90100000 or LCD <= a < LCD+4096:
            self.events.append((a, value, self.tick))
        if a == SSP+8: self.words_sent.append(value); self.queued = True
        if a == 0x900a0008 and value == 2: self.reset = True; uc.emu_stop()
    def code(self, uc, pc, size, unused):
        self.steps += 1
        if pc == STOP: uc.emu_stop(); return
        instruction = self.word(pc)
        if instruction & 0xff100f10 == 0xee100f10:
            assert (instruction >> 16)&15 == 1
            uc.reg_write(REGS[(instruction >> 12)&15], self.control); uc.reg_write(UC_ARM_REG_PC, pc+4)
    def call(self, name, *args):
        self.uc.reg_write(UC_ARM_REG_CPSR, self.cpsr); self.uc.reg_write(UC_ARM_REG_SP, STACK)
        self.uc.reg_write(UC_ARM_REG_LR, STOP)
        for i, r in enumerate(REGS[4:12]): self.uc.reg_write(r, 0xabcd0000+i)
        for r, v in zip(REGS, args): self.uc.reg_write(r, v)
        self.writes = []; self.steps = 0
        self.uc.emu_start(self.symbols[name] if isinstance(name, str) else name, STOP+4, count=4000000)
        if not self.reset:
            assert self.uc.reg_read(UC_ARM_REG_PC) == STOP, ('instruction budget', name, self.steps)
            assert self.uc.reg_read(UC_ARM_REG_SP) == STACK
            assert [self.uc.reg_read(r)for r in REGS[4:12]] == list(range(0xabcd0000, 0xabcd0008))
        return self.uc.reg_read(UC_ARM_REG_R0)


def verify(elf_path, native_path):
    _, blob, native_symbols = load_module(native_path); elf = elf_path.read_bytes(); rows = []
    for case in ('bad-checksum', 'bad-geometry', 'MMU-on', 'IRQ-unmasked', 'clock-transition'):
        f = Fixture(elf, blob)
        if case == 'bad-checksum': f.words(PROFILE+124, [0])
        if case == 'bad-geometry': struct.pack_into('<H', f.profile, 40, 319); f.set_profile()
        if case == 'MMU-on': f.control = 1
        if case == 'IRQ-unmasked': f.cpsr = 0x53
        if case == 'clock-transition': f.words(0x900b0000, [0x10100])
        assert f.call('pnda_begin') == 0 and not f.reset and not f.events
        assert all(SRAM <= a < a+n <= SRAM+0xd000 or STACK-8192 <= a < a+n <= STACK for a, n in f.writes)
        assert bytes(f.uc.mem_read(DECODER, FRAME_BYTES)) == bytes([0x5a])*FRAME_BYTES
        rows.append(dict(case=case, result='refused-before-frame-or-MMIO-write', instructions=f.steps))
    for case in ('success', 'stalled-timer', 'SSP-already-enabled', 'stalled-SSP-receive'):
        f = Fixture(elf, blob)
        if case == 'stalled-timer': f.timer_stalled = True
        if case == 'SSP-already-enabled': f.words(SSP+4, [2])
        if case == 'stalled-SSP-receive': f.rx_stalled = True
        result = f.call('pnda_begin')
        assert all(SRAM <= a < a+n <= SRAM+0xd000 or STACK-8192 <= a < a+n <= STACK or
                   DECODER <= a < a+n <= DECODER+FRAME_BYTES or
                   0x90000000 <= a < a+n <= 0x90100000 or LCD <= a < a+n <= LCD+4096
                   for a, n in f.writes)
        if case != 'success':
            assert f.reset
            rows.append(dict(case=case, result='bounded-reset-boundary', instructions=f.steps)); continue
        assert result == 1 and not f.reset and f.words_sent == [0x122, 0x233, 0x7ef, 0x3004]
        assert f.word(LCD+16) == DECODER and f.word(LCD+20) == DECODER and f.word(LCD+24) == 0x92d
        assert [v for a, v, _ in f.events if a == LCD+24] == [0, 0x12d, 0x92d]
        assert f.word(0x900b0018) == 0xa5a5 and f.word(0x900a0004) == 0x1800
        assert f.word(SSP) == 7 and f.word(SSP+4) == 0 and f.word(SSP+16) == 2 and f.word(SSP+20) == 0xf
        f.call('pnda_progress', 0x123, 1, 4)
        assert any(DECODER <= a < DECODER+FRAME_BYTES for a, _ in f.writes)
        picture = bytes(f.uc.mem_read(DECODER, FRAME_BYTES)); f.call('pnda_handoff')
        assert not f.reset and f.word(native_symbols['pnna_state']) == 1
        assert f.word(LCD+16) == FRAME and f.word(LCD+20) == FRAME
        # Handoff may complete the final progress bar before copying it.
        assert bytes(f.uc.mem_read(FRAME, FRAME_BYTES)) == bytes(f.uc.mem_read(DECODER, FRAME_BYTES))
        f.call('pnda_progress', 0x124, 2, 4)
        assert not any(DECODER <= a < DECODER+FRAME_BYTES or FRAME <= a < FRAME+FRAME_BYTES for a, _ in f.writes)
        rows.append(dict(case=case, result='panel-order-and-actual-native-ARM-handoff-pass',
                         SSP_words=f.words_sent, AAPCS_preserved=True, maximum_stack_observed=STACK-f.low_stack,
                         no_draw_after_handoff=True))
    f = Fixture(elf, blob); assert f.call('pnda_begin') == 1
    f.words(LCD+16, [0x11b00000]); f.call('pnda_progress', 0x123, 1, 4); assert f.reset
    rows.append(dict(case='changed-controller', result='reset-before-further-frame-write'))
    f = Fixture(elf, blob); assert f.call('pnda_begin') == 1
    f.words(FRAME, [0])
    assert f.call('pnda_handoff') == 0 and not f.reset and f.word(LCD+16) == DECODER
    # Enter at the real BL pnda_handoff in the compiled parent. The earlier
    # decoder/capacity stages are not replayed; their caller register/stack
    # values are explicit fixtures. The actual failure branch must reset.
    f.call(f.handoff_call); assert f.reset
    assert f.word(LCD+16) == DECODER and f.word(FRAME) == 0
    assert not any(0x11800000 <= a < 0x118005a0 or FRAME <= a < FRAME+FRAME_BYTES for a, _ in f.writes)
    rows.append(dict(case='native-take-refusal', result='actual-parent-failure-branch-resets-before-reuse',
                     parent_BL=f.handoff_call, preceding_decode_and_binding_executed=False))
    return dict(schema='si34-SRAM-display-actual-ARM-boundary/1', passed=True, cases=rows,
                elf=pin(elf_path), native_build=pin(native_path), tool=pin(__file__),
                profile='explicit component PNLD with valid CRC and two manufacturing SPI pairs',
                CP15_reads='explicit SRAM ownership contract at actual MRC instructions',
                MMIO='explicit SSP FIFO, advancing/stalled 32768Hz timer and register model',
                whole_guest_or_physical_panel_qualified=False,
                actual_native_take_executed=True, source_guards_replaced=False)


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    for name in ('elf', 'native-build', 'output'): p.add_argument('--'+name, type=Path, required=True)
    a = p.parse_args(); result = verify(a.elf, a.native_build)
    with a.output.open('x') as f: json.dump(result, f, indent=2); f.write('\n')
    print(json.dumps(pin(a.output)))
