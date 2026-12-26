"""Check the linked CX SRAM journal and shared launcher reader on ARM926."""

import struct
import sys
import zlib
from pathlib import Path

import unicorn as un
from unicorn import arm_const as arm

from cx_guest.splash import lookup

SRAM = 0xA4000000
FAST = 0x90030000
SLOT = FAST + 0xF00
BASE = 0x11000000
STACK = BASE + 0xF0000
STOP = BASE + 0xE0000
OUTPUT = BASE + 0xD0000
TABLE = 0x11344000


def verify(folder: Path) -> None:
    cpu = un.Uc(un.UC_ARCH_ARM, un.UC_MODE_ARM)
    cpu.ctl_set_cpu_model(arm.UC_CPU_ARM_926)
    for address, size in (
        (BASE, 0x100000),
        (SRAM, 0x20000),
        (TABLE, 16384),
        (FAST, 4096),
        (0x900B0000, 4096),
        (0x900D0000, 4096),
    ):
        cpu.mem_map(address, size)
    cpu.mem_write(BASE, (folder / "launcher.bin").read_bytes())
    cpu.mem_write(SRAM, (folder / "sram.bin").read_bytes())
    reader = BASE + lookup(folder / "launcher.elf")["pn_last_boot_words"]
    sram = lookup(folder / "sram.elf")
    prefix = bytes(range(256)) * 15
    cpu.mem_write(FAST, prefix)

    def call(entry: int, *args: int) -> int:
        cpu.reg_write(arm.UC_ARM_REG_CPSR, 0xD3)
        for i, value in enumerate(args):
            cpu.reg_write(arm.UC_ARM_REG_R0 + i, value)
        cpu.reg_write(arm.UC_ARM_REG_SP, STACK)
        cpu.reg_write(arm.UC_ARM_REG_LR, STOP)
        cpu.emu_start(entry, STOP, count=50000)
        assert cpu.reg_read(arm.UC_ARM_REG_PC) == STOP
        assert cpu.reg_read(arm.UC_ARM_REG_SP) == STACK
        value = int(cpu.reg_read(arm.UC_ARM_REG_R0))
        return value if value < 0x80000000 else value - (1 << 32)

    def attempt(number: int) -> None:
        assert call(sram["pn_stage_begin"]) == 1, "CX could not start a fresh attempt"
        call(sram["pn_stage_note"], 32, 0x14000000, 0x10000000)
        assert call(reader, OUTPUT) == 1
        raw = cpu.mem_read(SLOT, 64)
        w = struct.unpack("<16I", raw)
        assert w[2:4] == (number, 2) and w[6:8] == (32, 0)
        assert w[11:13] == (0x14000000, 0x10000000)
        assert w[14] == zlib.crc32(raw[:56]) and w[15] == (w[14] ^ 0xFFFFFFFF | 1)
        assert cpu.mem_read(OUTPUT, 56) == raw[:56]

    cpu.mem_write(SLOT, bytes(range(64)))
    assert call(reader, OUTPUT) == 0
    attempt(1)
    attempt(2)
    call(sram["pn_stage_failure"], 0x3001, 1, 2)
    assert call(reader, OUTPUT) == 1
    assert struct.unpack("<14I", cpu.mem_read(OUTPUT, 56))[7] == 0x3001
    attempt(3)  # previous failure must not survive a successful new begin
    cpu.mem_write(SLOT + 60, bytes(4))  # reset before final commit
    assert call(reader, OUTPUT) == -2  # incomplete PNST
    attempt(1)
    assert cpu.mem_read(FAST, len(prefix)) == prefix
    assert cpu.mem_read(SLOT + 64, 192) == bytes(192)

    # Stock CX 4.5 uses an uncached 1 MiB identity section for the APB.
    for section in (BASE, TABLE & 0xFFF00000, 0x90000000):
        cpu.mem_write(TABLE + (section >> 20) * 4, struct.pack("<I", section | 0xC12))
    cpu.reg_write(arm.UC_ARM_REG_CP_REG, (15, 0, 0, 2, 0, 0, 0, TABLE))
    cpu.reg_write(arm.UC_ARM_REG_CP_REG, (15, 0, 0, 3, 0, 0, 0, 3))
    cpu.reg_write(arm.UC_ARM_REG_CP_REG, (15, 0, 0, 1, 0, 0, 0, 0x5107F))
    assert call(reader, OUTPUT) == 1
    cpu.mem_write(TABLE + 0x900 * 4, bytes(4))
    cpu.mem_unmap(FAST, 4096)
    assert call(reader, OUTPUT) == -1  # unreadable mapping


if __name__ == "__main__":
    verify(Path(sys.argv[1]))
    print("CX retained slot initialization, sequence, torn write and reader mapping passed")
