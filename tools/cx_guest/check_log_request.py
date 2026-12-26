"""Test the log driver's task and high-level interrupt timeout paths."""

import argparse
import struct
import tempfile
from pathlib import Path

import unicorn as un
from unicorn import arm_const as arm

from cx_guest.boot import BASE
from cx_guest.early import CURRENT
from cx_guest.log_request import LOG_PAUSE, LOG_REQUEST, log_request

STACK = 0x12801000
RETURN = 0x12800004
THREAD = 0x12800100
SEMAPHORE = 0x103A6A8C
CLEAR = 0x103A2928
SEND = 0x103A5710
RECEIVE = 0x103A2784
RELEASE = 0x103A6944


def verify(work: Path, out: Path) -> None:
    args = log_request(work, out)
    cpu = un.Uc(un.UC_ARCH_ARM, un.UC_MODE_ARM)
    cpu.ctl_set_cpu_model(arm.UC_CPU_ARM_926)
    calls: list[tuple[int, int]] = []
    for page in (
        0x100AD000,
        0x100AE000,
        0x103A2000,
        0x103A5000,
        0x103A6000,
        0x1136C000,
        0x1138B000,
        CURRENT & ~4095,
        STACK - 4096,
        LOG_REQUEST,
    ):
        cpu.mem_map(page, 4096)

    def put(addr: int, value: int) -> None:
        cpu.mem_write(addr, struct.pack("<I", value))

    def get(addr: int) -> int:
        return int.from_bytes(cpu.mem_read(addr, 4), "little")

    with (work / "entry.bin").open("rb") as f:
        f.seek(LOG_PAUSE - BASE)
        cpu.mem_write(LOG_PAUSE, f.read(0xCC))
    cpu.mem_write(LOG_REQUEST, Path(args[2]).read_bytes())
    put(LOG_PAUSE, int(args[5], 0))
    put(0x1136CE50 + 0x1C, 1)

    def service(cpu: un.Uc, pc: int, size: int, ctx: object) -> None:
        result = 0
        timeout = 0
        if pc == SEMAPHORE:
            timeout = cpu.reg_read(arm.UC_ARM_REG_R1)
            result = busy
        elif pc == SEND:
            timeout = cpu.reg_read(arm.UC_ARM_REG_R3)
            assert get(cpu.reg_read(arm.UC_ARM_REG_R1)) & 255 == 4
        elif pc == RECEIVE:
            timeout = get(cpu.reg_read(arm.UC_ARM_REG_SP))
            result = response
        calls.append((pc, timeout))
        cpu.reg_write(arm.UC_ARM_REG_R0, result & 0xFFFFFFFF)
        cpu.reg_write(arm.UC_ARM_REG_PC, cpu.reg_read(arm.UC_ARM_REG_LR))

    for address in (SEMAPHORE, CLEAR, SEND, RECEIVE, RELEASE):
        cpu.hook_add(un.UC_HOOK_CODE, service, begin=address, end=address)
    for tag in (0, 0x5441534B, 0x48495352):
        put(CURRENT, THREAD if tag else 0)
        put(THREAD + 12, tag)
        for busy, response, request in ((-51, 0, 200), (0, -36, 200), (0, 0, 37), (0, -36, 0)):
            timeout = 0 if tag == 0x48495352 else request
            calls.clear()
            cpu.reg_write(arm.UC_ARM_REG_CPSR, 0x13)
            cpu.reg_write(arm.UC_ARM_REG_SP, STACK)
            cpu.reg_write(arm.UC_ARM_REG_LR, RETURN)
            cpu.reg_write(arm.UC_ARM_REG_R0, 4)
            cpu.reg_write(arm.UC_ARM_REG_R1, request)
            cpu.emu_start(LOG_PAUSE, RETURN, count=300)
            assert cpu.reg_read(arm.UC_ARM_REG_PC) == RETURN
            assert cpu.reg_read(arm.UC_ARM_REG_SP) == STACK
            assert cpu.reg_read(arm.UC_ARM_REG_R0) == ((busy or response) & 0xFFFFFFFF)
            expected = [(SEMAPHORE, timeout)]
            if not busy:
                expected += [(CLEAR, 0), (SEND, timeout), (RECEIVE, timeout), (RELEASE, 0)]
            assert calls == expected


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("work", type=Path)
    with tempfile.TemporaryDirectory() as tmp:
        verify(parser.parse_args().work, Path(tmp))
    print("Native log task timeouts, HISR no-wait and failure status passed")
