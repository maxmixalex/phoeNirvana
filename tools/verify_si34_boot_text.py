#!/usr/bin/env python3
"""Run the actual stage renderer as ARM and compare to the original font bits.

Explicit framebuffer, timer and owner fixtures only. Saved PNGs are component
renderings, not screenshots of a guest boot, a movie, or physical validation.
"""
import argparse
import io
import json
from pathlib import Path
import struct
import subprocess
from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_HOOK_CODE, UC_HOOK_MEM_WRITE
from unicorn.arm_const import (UC_CPU_ARM_926, UC_ARM_REG_R0, UC_ARM_REG_R1,
    UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC,
    UC_ARM_REG_CPSR)
from si34_boot_font import ROOT, load_font, pin, stage_lines, require

STATE, FRAME, STACK, STOP = 0x20000000, 0x21000040, 0x2200f000, 0x30000000
STRIDE, HEIGHT, GUARD = 328, 240, 32
REGS = (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)


def expected_line(font, text):
    """Read the complete original glyph atlas, not the generated C subset."""
    word = lambda at: struct.unpack_from('<I', font, at)[0]
    locations, metrics, bitmap, pixels = (word(at) for at in (0x7c, 0x80, 0x8c, 0x94))
    stride = struct.unpack_from('<H', font, bitmap+10)[0]
    # The exact font's Unicode range 31..126 begins at glyph 1. load_font has
    # validated that whole font's immutable identity and complete Unicode map.
    indices = [ord(c)-30 for c in text]
    pen = (320-sum(font[metrics+4*i] for i in indices))//2
    picture = [0]*(320*13)
    for index in indices:
        start, end = word(locations+4*index), word(locations+4*(index+1))
        advance, bearing = struct.unpack_from('<Bb', font, metrics+4*index)
        for row in range(13):
            for bit in range(start, end):
                if font[pixels+row*stride+bit//8] & (128 >> (bit & 7)):
                    x = pen+bearing+bit-start
                    require(0 <= x < 320, 'original font line clips')
                    picture[row*320+x] = 65535
        pen += advance
    return struct.pack('<'+str(len(picture))+'H', *picture)


class Renderer:
    def __init__(self, elf):
        self.uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        self.uc.ctl_set_cpu_model(UC_CPU_ARM_926)
        self.uc.ctl_set_tcg_buffer_size(4 << 20)
        for address, count in ((0x10000000, 65536), (STATE, 4096),
                               (0x21000000, 0x30000), (0x22000000, 65536), (STOP, 4096)):
            self.uc.mem_map(address, count)
        image = ELFFile(io.BytesIO(elf))
        self.symbols = {s.name: s['st_value'] for s in image.get_section_by_name('.symtab').iter_symbols() if s.name}
        for segment in image.iter_segments():
            if segment['p_type'] == 'PT_LOAD':
                require(0x10000000 <= segment['p_vaddr'] < segment['p_vaddr']+segment['p_memsz'] <= 0x10010000,
                        'renderer code extent')
                self.uc.mem_write(segment['p_vaddr'], segment.data())
        self.uc.mem_write(FRAME-2*GUARD, b'\xce\xfa'*(STRIDE*HEIGHT+2*GUARD))
        self.writes = []
        self.steps, self.low_stack = 0, STACK
        self.uc.hook_add(UC_HOOK_MEM_WRITE, self.write)
        self.uc.hook_add(UC_HOOK_CODE, self.instruction)

    def write(self, uc, access, address, size, value, unused):
        if FRAME <= address < FRAME+STRIDE*HEIGHT*2:
            self.writes.append((address, size))

    def instruction(self, uc, pc, size, unused):
        self.steps += 1
        self.low_stack = min(self.low_stack, uc.reg_read(UC_ARM_REG_SP))

    def call(self, name, *args):
        self.uc.reg_write(UC_ARM_REG_CPSR, 0xd3)
        self.uc.reg_write(UC_ARM_REG_SP, STACK)
        self.uc.reg_write(UC_ARM_REG_LR, STOP)
        for register, value in zip(REGS, args):
            self.uc.reg_write(register, value)
        if len(args) > 4:
            self.uc.mem_write(STACK, struct.pack('<'+'I'*(len(args)-4), *args[4:]))
        self.writes, self.steps, self.low_stack = [], 0, STACK
        self.uc.emu_start(self.symbols[name], STOP, count=2000000)
        require(self.uc.reg_read(UC_ARM_REG_PC) == STOP and self.uc.reg_read(UC_ARM_REG_SP) == STACK,
                'renderer exceeded instruction budget or stack contract')
        return self.uc.reg_read(UC_ARM_REG_R0)

    def frame(self):
        return bytes(self.uc.mem_read(FRAME, STRIDE*HEIGHT*2))

    def line(self):
        return b''.join(bytes(self.uc.mem_read(FRAME+y*STRIDE*2, 640)) for y in range(134, 147))

    def guards(self):
        require(bytes(self.uc.mem_read(FRAME-2*GUARD, 2*GUARD)) == b'\xce\xfa'*GUARD and
                bytes(self.uc.mem_read(FRAME+STRIDE*HEIGHT*2, 2*GUARD)) == b'\xce\xfa'*GUARD,
                'frame canary changed')
        frame = self.frame()
        require(all(frame[(y*STRIDE+320)*2:(y+1)*STRIDE*2] == b'\xce\xfa'*(STRIDE-320)
                    for y in range(HEIGHT)), 'stride padding changed')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('font', 'compiler', 'output'):
        parser.add_argument('--'+name, type=Path, required=True)
    args = parser.parse_args()
    font = load_font(args.font)
    output = args.output.resolve(); output.mkdir(parents=True, exist_ok=False)
    elf = output/'boot-text.elf'
    command = [str(args.compiler.resolve()), '-Os', '-mcpu=arm926ej-s', '-marm', '-nostdlib',
        '-ffreestanding', '-fno-builtin', '-fno-stack-protector', '-fno-unwind-tables',
        '-fno-asynchronous-unwind-tables', '-fno-pie', '-Wl,--build-id=none',
        '-Wl,-Ttext=0x10000000,-e,pnba_begin,-z,max-page-size=4096', '-Wall', '-Wextra', '-Werror',
        '-DPN_BOOT_FONT_HEADER="pn_boot_font.private.h"', '-I'+str(Path(font['header']['path']).parent),
        '-I'+str(ROOT/'src/boot_display'), str(ROOT/'src/boot_display/pn_boot_animation.c'), '-o', str(elf)]
    result = subprocess.run(command, capture_output=True)
    (output/'COMPILE.txt').write_bytes(result.stdout+result.stderr); result.check_returncode()
    original_font = Path(font['font']['path']).read_bytes()
    cases, images = [], []
    for color_format in (0, 1):
        fixture = Renderer(elf.read_bytes())
        require(fixture.call('pnba_begin', STATE, FRAME, STRIDE*HEIGHT, STRIDE, color_format, 1, 60000) == 1,
                'renderer did not acquire explicit frame')
        for stage, text in enumerate(stage_lines(), 1):
            before = fixture.frame()
            require(fixture.call('pnba_step', STATE, 1, 60000, stage, 0, 0) == 3, 'stage dirty row mask')
            work, stack = fixture.steps, STACK-fixture.low_stack
            require(fixture.line() == expected_line(original_font, text), 'ARM pixels differ from original font atlas')
            after = fixture.frame()
            # No time elapsed: the same bar pixels and original artwork remain.
            require(before[:134*STRIDE*2] == after[:134*STRIDE*2] and
                    before[147*STRIDE*2:] == after[147*STRIDE*2:], 'stage draws outside its text line')
            require(fixture.call('pnba_step', STATE, 1, 60000, stage, 0, 0) == 0 and not fixture.writes,
                    'unchanged stage redraws text')
            fixture.guards()
            cases.append(dict(stage=stage, text=text, color_format=color_format,
                              original_atlas_pixels_equal=True, instructions=work, stack_bytes=stack))
            if color_format == 0 and stage in (1, 8, 11):
                from PIL import Image
                pixels = struct.unpack('<'+str(STRIDE*HEIGHT)+'H', after)
                rgb = bytes(channel for y in range(HEIGHT) for x in range(320)
                            for channel in ((pixels[y*STRIDE+x] >> 11)*255//31,
                                            ((pixels[y*STRIDE+x] >> 5) & 63)*255//63,
                                            (pixels[y*STRIDE+x] & 31)*255//31))
                path = output/f'component-stage-{stage}.png'
                Image.frombytes('RGB', (320, HEIGHT), rgb).save(path); images.append(pin(path))
        before = fixture.line()
        require(fixture.call('pnba_step', STATE, 1, 60000-1638, 11, 0, 0) == 1, 'animation frame dirty mask')
        require(fixture.line() == before and all(120 <= (address-FRAME)//(STRIDE*2) < 127
                                               for address, _ in fixture.writes), 'tick touched stage text')
        frame = fixture.frame()
        require(fixture.call('pnba_step', STATE, 2, 56000, 1, 0, 0) == 0 and fixture.frame() == frame,
                'foreign owner writes')
        require(fixture.call('pnba_error', STATE, 1, 0x80000012) == 1, 'owned error display')
        fixture.call('pnba_release', STATE, 1)
        frame = fixture.frame()
        require(fixture.call('pnba_step', STATE, 1, 50000, 1, 0, 0) == 0 and fixture.frame() == frame,
                'released owner writes')
        fixture.guards()
    report = dict(schema='si34-boot-text-ARM-component/1', passed=True, font_manifest=pin(args.font),
        elf=pin(elf), compiler=pin(args.compiler), command=command, tool=pin(__file__), cases=cases,
        sources=[pin(ROOT/'src/boot_display'/name) for name in
                 ('pn_boot_animation.c','pn_boot_animation.h','pn_boot_logo.h','pn_boot_stages.def')],
        images=images, image_meaning='actual compiled renderer in an explicit framebuffer fixture, not a guest boot',
        maximum_stack_bytes=max(row['stack_bytes'] for row in cases),
        original_logo_and_bar_unchanged=True, same_stage_tick_does_not_redraw_text=True,
        whole_guest_startup_observed=False, physical_execution=False)
    path=output/'VERIFY.json';path.write_text(json.dumps(report, indent=2)+'\n')
    print(json.dumps(dict(report=pin(path), stages=len(stage_lines()), cases=len(cases),
                          maximum_stack_bytes=report['maximum_stack_bytes'])))


if __name__ == '__main__':
    main()
