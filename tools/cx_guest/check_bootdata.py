"""Exercise the ARM Bootdata service on a local first-generation NAND, read-only."""

import argparse
import struct
import tempfile
from pathlib import Path

import unicorn as un
from unicorn import arm_const as arm

from cx_guest.bootdata import CONTROL, bootdata

RAM = 0x12500000
END = RAM + 0x200
OUTPUT = RAM + 0x100
FIFO = 0x81280000
TIMER = 0x900D0024
REQUEST = 0x81918000
STATUS = 0x81000380
PAGE = 2112


def verify(image: bytes, flash: Path) -> None:
    if flash.stat().st_size != 65536 * PAGE:
        raise ValueError("expected CX NAND with spare data")
    with flash.open("rb") as f:
        source = f.read(2048 * PAGE)
    cpu = un.Uc(un.UC_ARCH_ARM, un.UC_MODE_ARM)
    cpu.ctl_set_cpu_model(arm.UC_CPU_ARM_926)
    cpu.mem_map(CONTROL, 8192)
    cpu.mem_write(CONTROL, image)
    for base in (RAM, FIFO, REQUEST, STATUS & ~4095, TIMER & ~4095):
        cpu.mem_map(base, 4096)
    tick = 65535
    pos = 0
    busy = False
    reading = False
    pages: list[int] = []

    def write(c: un.Uc, _kind: int, at: int, n: int, v: int, _user: object) -> None:
        nonlocal pos, reading
        if RAM <= at < RAM + 4096 or CONTROL <= at < CONTROL + 8192:
            return
        assert n == 4 and at in (REQUEST, STATUS, 0x81000000)
        reading = at == 0x81000000
        if at == REQUEST:
            page, offset = v >> 16, v & 0xFFFF
            assert page < 2048 and offset in (0, 2048)
            pos = page * PAGE + offset
            if not offset:
                pages.append(page)

    def read(c: un.Uc, _kind: int, at: int, n: int, _v: int, _user: object) -> None:
        nonlocal tick, pos
        if at == TIMER:
            tick = (tick - 1) & 0xFFFF
            c.mem_write(TIMER, struct.pack("<I", tick))
        if at == FIFO:
            if reading:
                c.mem_write(at, source[pos : pos + 4])
                pos += 4
            else:
                c.mem_write(at, struct.pack("<I", 0 if busy else 0x40))

    cpu.mem_write(TIMER + 4, struct.pack("<I", 0x80))
    cpu.hook_add(un.UC_HOOK_MEM_WRITE, write)
    for port in (TIMER, FIFO):
        cpu.hook_add(un.UC_HOOK_MEM_READ, read, begin=port, end=port + 3)

    def issue(op: int) -> tuple[int, bytes]:
        cpu.mem_write(RAM, struct.pack("<5I", op, 0, 0xFFFFFFFF, 0, OUTPUT))
        cpu.mem_write(OUTPUT, b"\xa5" * 8)
        for reg, value in (
            (arm.UC_ARM_REG_CPSR, 0x13),
            (arm.UC_ARM_REG_R0, 0),
            (arm.UC_ARM_REG_R1, RAM),
            (arm.UC_ARM_REG_LR, END),
            (arm.UC_ARM_REG_SP, RAM + 4080),
        ):
            cpu.reg_write(reg, value)
        cpu.emu_start(CONTROL, END, count=15000000)
        assert cpu.reg_read(arm.UC_ARM_REG_PC) == END
        assert cpu.reg_read(arm.UC_ARM_REG_SP) == RAM + 4080
        assert cpu.reg_read(arm.UC_ARM_REG_CPSR) & 255 == 0x13
        status = int.from_bytes(cpu.mem_read(RAM + 8, 4), "little")
        assert status == cpu.reg_read(arm.UC_ARM_REG_R0)
        return status, bytes(cpu.mem_read(OUTPUT, 8))

    assert issue(1)[0] == 0 and pages
    start = pages[-1] * PAGE + 8
    record = source[start : start + 8]
    assert issue(1001) == (0, record)
    assert issue(1003) == (0, record[:2] + b"\xa5" * 6)
    assert issue(1002) == (0xFFFFFFFA, b"\xa5" * 8)
    busy = True
    assert issue(1004)[0] != 0
    assert issue(1001) == (0xFFFFFFFF, b"\xa5" * 8)
    busy = False
    assert issue(1001) == (0, record)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("work", type=Path)
    cli.add_argument("flash", type=Path)
    args = cli.parse_args()
    with tempfile.TemporaryDirectory() as folder:
        out = Path(folder)
        bootdata(args.work, out)
        verify((out / "cx_bootdata.bin").read_bytes(), args.flash)
    print("Stock status forwarded unchanged. Failed refresh invalidated the cache. No writes.")
