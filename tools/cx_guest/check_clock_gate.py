"""Test the CX peripheral clock provider with both live gate states and fallthrough."""

import argparse
import struct
import tempfile
from pathlib import Path

import unicorn as un
from unicorn import arm_const as arm

from cx_guest.board_io import CLOCK_ENABLE, CLOCK_QUERY, ON_LEVEL, board_io
from cx_guest.boot import BASE

PMU = 0x900B0000
DISABLED = PMU + 24
RETURN = 0x10002800


def verify(work: Path, out: Path) -> None:
    args = iter(board_io(work, out))
    cpu = un.Uc(un.UC_ARCH_ARM, un.UC_MODE_ARM)
    cpu.ctl_set_cpu_model(arm.UC_CPU_ARM_926)
    cpu.mem_map(BASE, 0x1000000)
    cpu.mem_map(0x11500000, 0x200000)
    cpu.mem_map(PMU, 4096)
    for flag in args:
        address = int(next(args), 0)
        item = next(args)
        data = Path(item).read_bytes() if flag == "--load" else struct.pack("<I", int(item, 0))
        cpu.mem_write(address, data)

    def read() -> int:
        return int.from_bytes(cpu.mem_read(DISABLED, 4), "little")

    writes = []
    cpu.hook_add(un.UC_HOOK_MEM_WRITE, lambda _c, _a, at, n, v, _u: writes.append((at, n, v)))

    def call(fn: int, index: int, mask: int) -> int:
        cpu.reg_write(arm.UC_ARM_REG_CPSR, mask | 0x13)
        cpu.reg_write(arm.UC_ARM_REG_R0, index)
        cpu.reg_write(arm.UC_ARM_REG_LR, RETURN)
        stop = RETURN if index == 10 else fn + 4
        cpu.emu_start(fn, stop, count=25)
        assert cpu.reg_read(arm.UC_ARM_REG_PC) == stop
        assert cpu.reg_read(arm.UC_ARM_REG_CPSR) & 0xFF == mask | 0x13
        return int(cpu.reg_read(arm.UC_ARM_REG_R0))

    for mask in (0, 0x40, 0x80, 0xC0):
        for value in (0, 0x10, 0xFFFFFFEF, 0xFFFFFFFF):
            cpu.mem_write(PMU + 0x28, struct.pack("<I", value))
            writes.clear()
            assert call(ON_LEVEL, 10, mask) == (value >> 4) & 1 and not writes
        for value in (0, 0xFFFFFFFF, 0x55555555, 0xAAAAAAAA):
            cpu.mem_write(DISABLED, struct.pack("<I", value))
            writes.clear()
            assert call(CLOCK_QUERY, 10, mask) == (value >> 10) & 1 and not writes
            call(CLOCK_ENABLE, 10, mask)
            assert read() == value & ~0x400
            assert call(CLOCK_QUERY, 10, mask) == 0
            for index in (0, 9, 11, 26, 31):
                for fn, op in ((CLOCK_QUERY, 1003), (CLOCK_ENABLE, 1002)):
                    assert call(fn, index, mask) == index and cpu.reg_read(arm.UC_ARM_REG_R3) == op
            assert writes == [(DISABLED, 4, value & ~0x400)]


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("work", type=Path)
    with tempfile.TemporaryDirectory() as folder:
        verify(cli.parse_args().work, Path(folder))
    print(
        "Clock readback in both states, masked update, interrupt preservation and guest fallback passed"
    )
