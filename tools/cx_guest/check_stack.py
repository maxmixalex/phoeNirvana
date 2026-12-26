"""Exercise the linked CX launcher's stack check on stock and Ndless page tables."""

import argparse
import struct
from pathlib import Path

import unicorn as un
from build_cx_close import symbols
from unicorn import arm_const as arm

CODE, END, CTX = 0x13C00000, 0x13C0FFF0, 0x13C10000
TTBR, TASK, CURRENT = 0x11344000, 0x1141F754, 0x1140760C
EXT, STOCK, HEAP = 0x17FE0000, 0x18000000, 0x12100000


def check(build: Path) -> None:
    cpu = un.Uc(un.UC_ARCH_ARM, un.UC_MODE_ARM)
    cpu.ctl_set_cpu_model(arm.UC_CPU_ARM_926)
    names = symbols(build / "launcher.elf")
    cpu.mem_map(CODE, 0x20000)
    cpu.mem_map(0x11300000, 0x200000)
    cpu.mem_write(CODE, (build / "launcher.bin").read_bytes())

    def put(addr: int, value: int) -> None:
        cpu.mem_write(addr, struct.pack("<I", value))

    # Page tables are consumed by the actual ARM code. Only the CPU probe
    # gets synthetic register values; Unicorn uses a separate emulator stack.
    state = struct.pack("<5I", 0xD3, STOCK + 0xF000, 0x5107F, TTBR, 3)

    def registers(cpu: un.Uc, pc: int, size: int, data: object) -> None:
        cpu.mem_write(cpu.reg_read(arm.UC_ARM_REG_R0), state)
        cpu.reg_write(arm.UC_ARM_REG_PC, cpu.reg_read(arm.UC_ARM_REG_LR))

    probe = CODE + names["pnl_live_cpu_read"][0]
    cpu.hook_add(un.UC_HOOK_CODE, registers, begin=probe, end=probe)
    for i in range(0x100, 0x13E):
        put(TTBR + 4 * i, (i << 20) | 0xC1E)
    put(TTBR + 4 * 0x180, 0x11368C11)
    for i in range(16):
        put(0x11368C00 + 4 * i, 0x13EA0FFD)
    put(CURRENT, TASK)
    put(CURRENT + 8, TASK)
    put(TASK + 12, 0x5441534B)
    put(TASK + 0x28, STOCK + 0xFDF8)
    put(TASK + 0x30, 0xFE00)

    def expect(low: int, expected: int) -> None:
        put(TASK + 0x24, low)
        cpu.mem_write(CTX, state + bytes(128))
        for reg, value in ((0, CTX), (1, 1), (2, 0), (3, 0)):
            cpu.reg_write(arm.UC_ARM_REG_R0 + reg, value)
        cpu.reg_write(arm.UC_ARM_REG_SP, CTX + 0xF000)
        cpu.reg_write(arm.UC_ARM_REG_LR, END)
        cpu.emu_start(CODE + names["pnl_live_validate"][0], END, count=50000)
        result = cpu.reg_read(arm.UC_ARM_REG_R0)
        if cpu.reg_read(arm.UC_ARM_REG_PC) != END or result != expected & 0xFFFFFFFF:
            raise RuntimeError(f"stack {low:#x}: expected {expected}, got {result:#x}")

    # A valid stack reaches the first (deliberately uninitialized) VFS lock.
    expect(STOCK, -5310)
    expect(HEAP, -5306)
    put(TTBR + 4 * 0x17F, 0x11369011)
    first = 0x11369000 + 224 * 4
    for i in range(32):
        put(first + 4 * i, (HEAP + i * 4096) | 0xFFE)
    expect(HEAP, -5310)
    expect(HEAP + 4096, -5306)
    state = struct.pack("<5I", 0xD3, EXT + 0x1000, 0x5107F, TTBR, 3)
    expect(HEAP, -5306)
    state = struct.pack("<5I", 0xD3, EXT + 0x8000, 0x5107F, TTBR, 3)
    expect(HEAP, -5310)
    put(first + 4 * 23, 0)
    expect(HEAP, -5306)
    print("CX: stock and extended stack accepted, missing or inconsistent pages rejected")


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("build", type=Path)
    check(cli.parse_args().build)
