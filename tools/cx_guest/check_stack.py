"""Check both stack validators in the linked handheld launcher on an emulated ARM926."""

import argparse
import struct
from pathlib import Path

import unicorn as un
from build_cx_close import symbols
from unicorn import arm_const as arm

CODE = 0x13C00000
EXT, STOCK, HEAP = 0x17FE0000, 0x18000000, 0x123C3000
STACK_ERROR, FIRST_LOCK = -5306, -5310


def check(build: Path, *, cx: bool) -> None:
    cpu = un.Uc(un.UC_ARCH_ARM, un.UC_MODE_ARM)
    cpu.ctl_set_cpu_model(arm.UC_CPU_ARM_926)
    names = symbols(build / "launcher.elf")
    binary = (build / "launcher.bin").read_bytes()
    ctx = CODE + ((len(binary) + 4095) & ~4095)
    end = ctx + 0xFFF0
    cpu.mem_map(CODE, end + 16 - CODE)
    cpu.mem_write(CODE, binary)
    # Live VFS selects the board ABI from the original reset vector.
    cpu.mem_map(0x10000000, 4096)
    cpu.mem_write(0x10000020, struct.pack("<I", 0x103B1860 if cx else 0x102DC6B0))
    if cx:
        prefix = "cx_"
        ttbr, task, current = 0x11344000, 0x1141F754, 0x1140760C
        ram_end, backing = 0x13E, 0x13EA0000
    else:
        prefix = ""
        ttbr, task, current = 0x10AFC000, 0x10B60000, 0x10B89B34
        ram_end, backing = 0x11E, 0x11EA0000
    cpu.mem_map(ttbr & ~0xFFFFF, 0x200000)
    table = ttbr + 0x24C00

    def put(addr: int, value: int) -> None:
        cpu.mem_write(addr, struct.pack("<I", value))

    # The linked guard reads real descriptors. Only the register probe is
    # replaced because Unicorn's host-side fixture has its own call stack.
    state = b""

    def registers(cpu: un.Uc, pc: int, size: int, data: object) -> None:
        cpu.mem_write(cpu.reg_read(arm.UC_ARM_REG_R0), state)
        cpu.reg_write(arm.UC_ARM_REG_PC, cpu.reg_read(arm.UC_ARM_REG_LR))

    probe = CODE + names[prefix + "pnl_live_cpu_read"][0]
    validate = CODE + names[prefix + "pnl_live_validate"][0]
    cpu.hook_add(un.UC_HOOK_CODE, registers, begin=probe, end=probe)
    for i in range(0x100, ram_end):
        put(ttbr + 4 * i, (i << 20) | 0xC1E)
    put(ttbr + 4 * 0x180, table | 0x11)
    for i in range(16):
        put(table + 4 * i, backing | 0xFFD)
    put(current, task)
    put(current + 8, task)
    put(task + 12, 0x5441534B)
    put(task + 0x28, STOCK + 0xFDF8)
    put(task + 0x30, 0xFE00)

    def expect(low: int, expected: int, sp: int = STOCK + 0xFB40) -> None:
        nonlocal state
        state = struct.pack("<5I", 0xD3, sp, 0x5107F, ttbr, 3)
        put(task + 0x24, low)
        cpu.mem_write(ctx, state + bytes(128))
        for reg, value in ((0, ctx), (1, 1), (2, 0), (3, 0)):
            cpu.reg_write(arm.UC_ARM_REG_R0 + reg, value)
        cpu.reg_write(arm.UC_ARM_REG_SP, ctx + 0xF000)
        cpu.reg_write(arm.UC_ARM_REG_LR, end)
        cpu.emu_start(validate, end, count=50000)
        result = cpu.reg_read(arm.UC_ARM_REG_R0)
        if cpu.reg_read(arm.UC_ARM_REG_PC) != end or result != expected & 0xFFFFFFFF:
            raise RuntimeError(
                f"CX={cx}, stack {low:#x}, SP {sp:#x}: expected {expected}, got {result:#x}"
            )
        if expected == FIRST_LOCK:
            bounds = struct.unpack("<2I", cpu.mem_read(ctx + 32, 8))
            if bounds != (EXT if sp < STOCK + 8192 else STOCK, STOCK + 0xFDF8):
                raise RuntimeError(f"wrong accepted interval {bounds}")

    # A valid stack reaches the first (deliberately uninitialized) VFS lock.
    expect(STOCK, FIRST_LOCK)
    expect(STOCK, STACK_ERROR, STOCK + 8192 - 4)
    expect(STOCK, STACK_ERROR, STOCK + 0xFE00)
    put(table + 20, 0)
    expect(STOCK, STACK_ERROR)
    put(table + 20, backing | 0xFFD)
    if not cx:
        expect(HEAP, STACK_ERROR)
        print("CM: native stack and headroom bounds passed")
        return

    put(ttbr + 4 * 0x17F, (table + 1024) | 0x11)
    first = table + 1024 + 224 * 4

    def extension(flags: int) -> None:
        for i in range(32):
            put(first + 4 * i, (HEAP + i * 4096) | flags)

    # r2011 generated 64 KiB descriptors at 4 KiB strides. A page-aligned
    # heap allocation need not be 64 KiB aligned. W39 returned 0x14BA here.
    extension(0xFFD)
    expect(HEAP, FIRST_LOCK)
    expect(HEAP, FIRST_LOCK, STOCK + 8192)
    expect(HEAP, STACK_ERROR, STOCK + 8192 - 4)
    expect(HEAP, STACK_ERROR, EXT + 0x8000)
    put(table + 20, 0)
    expect(HEAP, STACK_ERROR)
    put(table + 20, backing | 0xFFD)

    # Correct small-page mappings can supply real extra headroom.
    extension(0xFFE)
    expect(HEAP, FIRST_LOCK)
    expect(HEAP, FIRST_LOCK, STOCK + 8192 - 4)
    expect(HEAP, FIRST_LOCK, EXT + 0x8000)
    expect(HEAP + 4096, STACK_ERROR, EXT + 0x8000)
    expect(HEAP, STACK_ERROR, EXT + 0x1000)
    put(first + 4 * 23, 0)
    expect(HEAP, STACK_ERROR, EXT + 0x8000)
    print("CX: stock, native headroom, legacy and current Ndless stack mappings passed")


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("build", type=Path)
    target = cli.parse_args().build
    check(target, cx=False)
    check(target, cx=True)
