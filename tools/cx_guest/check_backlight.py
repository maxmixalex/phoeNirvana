"""Run both stock brightness profiles through the ARM926 class-27 provider."""

import argparse
import struct
import tempfile
from pathlib import Path

import unicorn as un
from unicorn import arm_const as arm

from cx_guest.backlight import CONTROL, PANEL, SERVICE, backlight
from cx_guest.boot import BASE

PWM = 0x900F0020
TICK = 0x900D0024
OWNER = 0x12000000
REQUEST = OWNER + 256
RETURN = OWNER + 0x8000
STATE = 0x10BEFBB0


def verify(work: Path, out: Path, live: Path) -> None:
    args = backlight(work, out, live)
    code = Path(args[2]).read_bytes()
    cpu = un.Uc(un.UC_ARCH_ARM, un.UC_MODE_ARM)
    cpu.ctl_set_cpu_model(arm.UC_CPU_ARM_926)
    for page, size in (
        (CONTROL, 8192),
        (OWNER, 0x10000),
        (PWM & ~4095, 4096),
        (TICK & ~4095, 4096),
        (SERVICE & ~4095, 4096),
    ):
        cpu.mem_map(page, size)
    with (work / "entry.bin").open("rb") as f:
        f.seek((SERVICE & ~4095) - BASE)
        cpu.mem_write(SERVICE & ~4095, f.read(4096))
    cpu.mem_write(CONTROL, code)
    cpu.mem_write(SERVICE, struct.pack("<I", int(args[-1], 0)))
    cpu.mem_write(OWNER + 0x1C, struct.pack("<I", SERVICE - 0x70))

    def word(addr: int) -> int:
        return int.from_bytes(cpu.mem_read(addr, 4), "little")

    def tick(cpu: un.Uc, access: int, addr: int, size: int, value: int, ctx: object) -> None:
        if running:
            cpu.mem_write(addr, struct.pack("<I", (word(addr) - 1) & 0xFFFF))

    cpu.hook_add(un.UC_HOOK_MEM_READ, tick, begin=TICK, end=TICK)

    def command(op: int, value: int = 0, status: int = 0) -> int:
        cpu.mem_write(REQUEST, struct.pack("<4i", op, 0, -99, value))
        cpu.reg_write(arm.UC_ARM_REG_CPSR, 0x13)
        cpu.reg_write(arm.UC_ARM_REG_R0, OWNER)
        cpu.reg_write(arm.UC_ARM_REG_R1, REQUEST)
        cpu.reg_write(arm.UC_ARM_REG_SP, OWNER + 0xF000)
        cpu.reg_write(arm.UC_ARM_REG_LR, RETURN)
        cpu.emu_start(word(SERVICE), RETURN, count=400000)
        assert cpu.reg_read(arm.UC_ARM_REG_PC) == RETURN
        assert cpu.reg_read(arm.UC_ARM_REG_SP) == OWNER + 0xF000
        assert word(REQUEST + 8) == status & 0xFFFFFFFF
        return word(REQUEST + 12)

    running = True
    command(1)
    command(1002)
    assert word(PWM) == word(PANEL + 4)
    for kind in (0, 1):
        low, high, mid, step = struct.unpack_from("<4H", code, PANEL - CONTROL + 16 + kind * 8)
        cpu.mem_write(PANEL, struct.pack("<4I", kind, mid, mid, step))
        command(1)
        command(1003)
        assert word(PWM) == mid and word(STATE + 20) == step
        assert command(1006) == high - mid - step and word(PWM) == mid + step
        assert command(1007) == high - mid and word(PWM) == mid
        assert command(1008) == high - mid and word(PWM) == low
        assert command(1004) == high - mid
        command(1005, high - mid)
        assert word(PWM) == mid
        command(1005, high - low + 1, -110)
        assert word(PWM) == mid
        command(1005, 0)
        assert command(1006) == 0 and word(PWM) == high
        command(1001)
        assert word(PWM) == 0x100
        command(1005, 1, -110)
        command(1002)
        assert word(PWM) == high
        command(999, status=-6)
    running = False
    command(1001)
    command(1002, status=-50)
    assert word(PWM) == word(PANEL + 4)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("work", type=Path)
    parser.add_argument("stock_ram", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        verify(args.work, Path(tmp), args.stock_ram)
    print("CX PWM profile, stepping, dim/restore, bounds and timeout passed")
