"""Run CX SRAM display code on ARM926 with synthetic frames and a modeled timer."""

import argparse
import struct
import subprocess
import tempfile
from pathlib import Path

from cx64_raster_model import COLUMNS, decoder_args, lcd_profile
from elftools.elf.elffile import ELFFile
from unicorn import UC_ARCH_ARM, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_MODE_ARM, Uc
from unicorn.arm_const import (
    UC_ARM_REG_CPSR,
    UC_ARM_REG_LR,
    UC_ARM_REG_PC,
    UC_ARM_REG_R0,
    UC_ARM_REG_SP,
    UC_CPU_ARM_926,
)

FRAME, N = 0x12810000, 320 * 240 * 2
LCD, TIMER, STOP = 0xC0000000, 0x900D0024, 0x20000000
PROFILE, STACK, INPUT = 0xA400FC20, 0xA400F000, 0x13000000
ROWS = (0x2531004C, 0x110300EF, 0x013F3800, 0)


def build(compiler: str, elf: Path) -> None:
    subprocess.run(
        [
            compiler,
            *decoder_args(),
            "-Wl,-Ttext=0xa4000000,--entry=pnda_move_input",
            "-o",
            str(elf),
        ],
        check=True,
    )


def run(elf: Path, timing: tuple[int, ...], source: int, old: int, size: int) -> bytes:
    m = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    m.ctl_set_cpu_model(UC_CPU_ARM_926)
    m.mem_map(0x10000000, 64 << 20)
    m.mem_map(0xA4000000, 0x20000)
    m.mem_map(LCD, 4096)
    m.mem_map(TIMER & ~4095, 4096)
    m.mem_map(STOP, 4096)
    with elf.open("rb") as f:
        e = ELFFile(f)
        symbols = {
            sym.name: sym["st_value"] for sym in e.get_section_by_name(".symtab").iter_symbols()
        }
        for segment in e.iter_segments():
            if segment["p_type"] == "PT_LOAD":
                m.mem_write(segment["p_vaddr"], segment.data())
    control = 0x92D
    m.mem_write(PROFILE, lcd_profile(timing))
    m.mem_write(LCD, struct.pack("<7I", *timing, old, old, control))
    m.mem_write(old, b"\x22" * N)
    original = bytes((i * 71 + i // 256) & 255 for i in range(size))
    m.mem_write(source, original)
    m.reg_write(UC_ARM_REG_CPSR, 0xD3)
    m.reg_write(UC_ARM_REG_SP, STACK)
    writes = []
    tick = 1234

    def timer(cpu: Uc, kind: int, addr: int, width: int, val: int, user: object) -> None:
        nonlocal tick
        tick = (tick - 192) & 65535
        cpu.mem_write(addr, struct.pack("<I", tick))

    def record(cpu: Uc, kind: int, addr: int, width: int, val: int, user: object) -> None:
        assert addr in (LCD + 16, LCD + 20) and width == 4
        writes.append((addr, val))

    # Unmapped PWM and SPI make a CM power sequence here a hard failure.
    m.hook_add(UC_HOOK_MEM_WRITE, record, begin=LCD, end=LCD + 4095)
    m.hook_add(UC_HOOK_MEM_READ, timer, begin=TIMER, end=TIMER + 3)

    def call(name: str, *args: int) -> int:
        m.reg_write(UC_ARM_REG_LR, STOP)
        for n, value in enumerate(args):
            m.reg_write(UC_ARM_REG_R0 + n, value)
        m.emu_start(symbols[name], STOP, count=12_000_000)
        assert m.reg_read(UC_ARM_REG_PC) == STOP, name
        assert m.reg_read(UC_ARM_REG_SP) == STACK
        return int(m.reg_read(UC_ARM_REG_R0))

    call("pnda_move_input", source, size)
    assert writes[-2:] == [(LCD + 16, FRAME), (LCD + 20, FRAME)]
    collision = any(at < FRAME + N and at + n > FRAME for at, n in ((source, size), (old, N)))
    assert len(writes) == (4 if collision else 2)
    assert m.mem_read(INPUT, size) == original
    assert call("pnda_begin") == 1
    for stage in (24, 27, 29, 30):
        call("pnda_progress", stage, 1, 2)
    assert call("pnda_handoff") == 1
    assert m.mem_read(LCD + 24, 4) == struct.pack("<I", control)
    assert m.mem_read(INPUT, size) == original
    pixels = bytes(m.mem_read(FRAME, N))
    assert len(set(pixels)) > 4
    return pixels


def check(elf: Path) -> None:
    for src, old in [
        (0x12000000, 0x13FB5000),
        (INPUT - 512, 0x13FB5000),
        (INPUT + 512, 0x13FB5000),
        (FRAME, 0x13FB5000),
        (0x11000000, FRAME),
    ]:
        row = run(elf, ROWS, src, old, 196611)
        col = run(elf, COLUMNS, src, old, 196611)
        for x in range(320):
            for y in range(240):
                a = (y * 320 + x) * 2
                b = (x * 240 + y) * 2
                assert row[a : a + 2] == col[b : b + 2], (src, x, y)
    print(
        "CX SRAM display, high framebuffer, both overlap directions, scratch fallback and release passed."
    )


def main() -> None:
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument(
        "elf", type=Path, nargs="?", help="test a linked SRAM ELF instead of the fixture"
    )
    cli.add_argument("--compiler", default="arm-none-eabi-gcc")
    args = cli.parse_args()
    if args.elf is not None:
        check(args.elf)
        return
    with tempfile.TemporaryDirectory() as directory:
        elf = Path(directory) / "display.elf"
        build(args.compiler, elf)
        check(elf)


if __name__ == "__main__":
    main()
