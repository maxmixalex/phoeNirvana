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
LCD = 0xC0000000
PENDING = 0x116C1FF4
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
        (LCD, 4096),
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

    writes: list[int] = []

    def observe(cpu: un.Uc, access: int, addr: int, size: int, value: int, ctx: object) -> None:
        writes.append(value)

    cpu.hook_add(un.UC_HOOK_MEM_WRITE, observe, begin=PWM, end=PWM)

    def command(op: int, value: int = 0, status: int = 0) -> int:
        writes.clear()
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
    cpu.mem_write(LCD + 24, struct.pack("<I", 0x392D))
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
        cpu.mem_write(TICK, struct.pack("<I", 17))  # Counter wraps during the fade.
        assert command(1008) == high - mid and word(PWM) == low
        assert writes == [*range(mid - 6, low, -6), low]
        assert command(1008) == high - mid and not writes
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
        command(1005, high - mid)
        command(1008)
        command(100)
        assert word(STATE) == 1 and word(PWM) == 0x100
        command(101)
        assert writes == [0x1FF, mid] and not word(STATE)
        assert command(1004) == high - mid
        command(1002)
        assert not writes
        # Resume order on actual CX is normally class 27 then PL111.
        for _ in range(3):
            command(1001)
            assert writes == [0x100]
            command(100)
            assert not writes
            cpu.mem_write(LCD + 24, bytes(4))
            command(101)
            assert not writes and word(PWM) == 0x100 and word(PENDING)
            cpu.mem_write(LCD + 24, struct.pack("<I", 0x392D))
            cpu.reg_write(arm.UC_ARM_REG_LR, RETURN)
            cpu.emu_start(word(PENDING), RETURN, count=400000)
            assert not word(PENDING) and writes == [0x1FF, mid]
            command(1002)
            assert not writes and word(PWM) == mid
        command(999, status=-6)
    running = False
    command(1008, status=-50)
    assert writes == [low]
    command(100)
    command(101, status=-50)
    assert writes == [0x1FF, mid] and not word(STATE)
    command(1001)
    command(1002, status=-50)
    assert word(PWM) == word(PANEL + 4)
    # A reverse-direction panel must move numerically upward when dimming.
    running = True
    cpu.mem_write(
        PANEL, struct.pack("<4I4H", 0, mid, mid, (-step) & 0xFFFF, high, low, mid, (-step) & 0xFFFF)
    )
    command(1)
    command(1002)
    assert command(1008) == mid - low
    assert writes == [*range(mid + 6, high, 6), high]
    command(100)
    command(101)
    assert writes == [0x1FF, mid]


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("work", type=Path)
    parser.add_argument("stock_ram", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        verify(args.work, Path(tmp), args.stock_ram)
    print("CX PWM profiles, dim cadence, selected duty, suspend/resume and timeout passed")
