"""Exercise task forwarding and bounded HISR timing on an ARM926."""

import argparse
import struct
import tempfile
from pathlib import Path

import unicorn as un
from unicorn import arm_const as arm

from cx_guest.early import CURRENT
from cx_guest.irq_delay import DELAY, SITES, SLEEP, irq_delay

TIMER = 0x900D0000
THREAD = 0x12800000
SP = THREAD + 4096
RETURN = THREAD + 128


def verify(work: Path, out: Path) -> None:
    args = irq_delay(work, out)
    cpu = un.Uc(un.UC_ARCH_ARM, un.UC_MODE_ARM)
    cpu.ctl_set_cpu_model(arm.UC_CPU_ARM_926)
    pages = {THREAD, TIMER, CURRENT, SLEEP, DELAY, *(s[0] for s in SITES)}
    for page in pages:
        cpu.mem_map(page & ~4095, 4096)

    def put(at: int, value: int) -> None:
        cpu.mem_write(at, struct.pack("<I", value))

    cpu.mem_write(DELAY, Path(args[2]).read_bytes())
    put(SLEEP, 0xE12FFF1E)
    for i in range(3, len(args), 3):
        put(int(args[i + 1], 0), int(args[i + 2], 0))
    put(CURRENT, THREAD)
    ticks = 0
    reads = 0
    requests: list[int] = []

    def count(cpu: un.Uc, kind: int, address: int, size: int, value: int, ctx: object) -> None:
        nonlocal reads, ticks
        if address == TIMER + 4:
            if mode == "moving":
                # Start at a non-zero phase and repeat each counter value.
                phase = (reads // 3 + 8) % 21
                if not phase and reads % 3 == 0:
                    ticks += 1
                put(address, 20 - phase)
            reads += 1

    def task(cpu: un.Uc, pc: int, size: int, ctx: object) -> None:
        requests.append(cpu.reg_read(arm.UC_ARM_REG_R0))

    cpu.hook_add(un.UC_HOOK_MEM_READ, count, begin=TIMER, end=TIMER + 12)
    cpu.hook_add(un.UC_HOOK_CODE, task, begin=SLEEP, end=SLEEP)
    for address, link in SITES:
        for mode in ("task", "moving", "stopped", "disabled"):
            ticks = reads = 0
            requests.clear()
            put(THREAD + 12, 0x5441534B if mode == "task" else 0x48495352)
            put(TIMER + 8, 0 if mode == "disabled" else 0xE6)
            put(TIMER + 4, 12)
            cpu.reg_write(arm.UC_ARM_REG_CPSR, 0x13)
            cpu.reg_write(arm.UC_ARM_REG_SP, SP)
            cpu.reg_write(arm.UC_ARM_REG_LR, RETURN)
            cpu.reg_write(arm.UC_ARM_REG_R0, 10)
            expected = address + 4 if link else RETURN
            cpu.emu_start(address, expected, count=750000)
            assert cpu.reg_read(arm.UC_ARM_REG_PC) == expected
            assert cpu.reg_read(arm.UC_ARM_REG_SP) == SP
            assert cpu.reg_read(arm.UC_ARM_REG_CPSR) & 255 == 0x13
            assert requests == ([10] if mode == "task" else [])
            if mode == "moving":
                assert ticks == 10
            elif mode == "stopped":
                assert reads == 65537
            else:
                assert not reads
            if mode in ("stopped", "disabled"):
                assert cpu.reg_read(arm.UC_ARM_REG_R0) == 0xFFFFFFFF


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("work", type=Path)
    with tempfile.TemporaryDirectory() as tmp:
        verify(parser.parse_args().work, Path(tmp))
    print("Guest task sleep and ten HISR scheduler ticks, including bounded stall paths, passed")
