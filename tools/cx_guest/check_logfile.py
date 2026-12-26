"""Check first-generation CX log storage callbacks on ARM926 with injected file errors."""

import argparse
import struct
from pathlib import Path

import unicorn as un
from build_cx_close import symbols
from unicorn import arm_const as arm

from cx_guest.boot import LOG

GET, SET = 0x10495120, 0x10495204
SEEK, READ, WRITE = 0x10423934, 0x10423740, 0x10423BD4
FLUSH, CLOSE, OPEN = 0x10423150, 0x1042301C, 0x1042359C
RETURN, STACK, BUFFER = 0x12800004, 0x12804000, 0x12801000
ERR = 0xFFFFFFFF


def verify(work: Path) -> None:
    cpu = un.Uc(un.UC_ARCH_ARM, un.UC_MODE_ARM)
    cpu.ctl_set_cpu_model(arm.UC_CPU_ARM_926)
    names = symbols(work / "log.elf")
    cpu.mem_map(LOG, 4096)
    cpu.mem_write(LOG, (work / "log.bin").read_bytes())
    cpu.mem_map(RETURN & ~4095, 0x5000)
    state = names["state"][0]
    _, close, transfer, control, status = struct.unpack(
        "<5I", cpu.mem_read(names["operations"][0], 20)
    )
    calls: list[int] = []
    failure = 0

    def service(cpu: un.Uc, pc: int, size: int, ctx: object) -> None:
        calls.append(pc)
        result = 0
        if pc == GET:
            cpu.mem_write(cpu.reg_read(arm.UC_ARM_REG_R1), struct.pack("<I", state))
        elif pc == OPEN:
            result = 0 if failure == OPEN else BUFFER
        elif pc in (READ, WRITE):
            result = cpu.reg_read(arm.UC_ARM_REG_R2) - int(failure == pc)
            if pc == READ:
                cpu.mem_write(cpu.reg_read(arm.UC_ARM_REG_R0), bytes(result))
        elif pc == failure:
            result = ERR
        cpu.reg_write(arm.UC_ARM_REG_R0, result)
        cpu.reg_write(arm.UC_ARM_REG_PC, cpu.reg_read(arm.UC_ARM_REG_LR))

    for page in {GET & ~4095, SEEK & ~4095}:
        cpu.mem_map(page, 4096)
    for pc in (GET, SET, SEEK, READ, WRITE, FLUSH, CLOSE, OPEN):
        cpu.hook_add(un.UC_HOOK_CODE, service, begin=pc, end=pc)

    def invoke(pc: int, a: int = 0, b: int = 0, n: int = 0) -> int:
        cpu.reg_write(arm.UC_ARM_REG_CPSR, 0x13)
        cpu.reg_write(arm.UC_ARM_REG_SP, STACK)
        cpu.reg_write(arm.UC_ARM_REG_LR, RETURN)
        for i, value in enumerate((1, a, b, n)):
            cpu.reg_write(arm.UC_ARM_REG_R0 + i, value)
        cpu.mem_write(STACK, bytes(4))
        cpu.emu_start(pc, RETURN, count=15000)
        assert cpu.reg_read(arm.UC_ARM_REG_PC) == RETURN
        assert cpu.reg_read(arm.UC_ARM_REG_SP) == STACK
        return int(cpu.reg_read(arm.UC_ARM_REG_R0))

    for failure in (0, WRITE, FLUSH, CLOSE, OPEN):
        cpu.mem_write(state, struct.pack("<3I", BUFFER, 1, 0))
        calls.clear()
        assert invoke(transfer, 0, BUFFER, 1) == (ERR if failure else 0)
        assert invoke(status) == (ERR if failure else 0)
        assert invoke(close) == (ERR if failure else 0)
        assert invoke(close) == ERR
        assert calls.count(CLOSE) == (1 if failure else 2)
        if failure:
            assert invoke(LOG) == ERR
            assert calls.count(OPEN) == int(failure == OPEN)

    # The first erase page was not blank and writing the replacement was short.
    cpu.mem_write(state, struct.pack("<3I", BUFFER, 1, 0))
    failure = WRITE
    calls.clear()
    cpu.mem_write(BUFFER, struct.pack("<2I", 0, 1))
    assert invoke(control, 12, BUFFER) == ERR
    assert invoke(transfer, 0, BUFFER, 1) == ERR
    assert invoke(close) == ERR
    assert calls.count(WRITE) == calls.count(CLOSE) == 1


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("work", type=Path)
    verify(parser.parse_args().work)
    print("CX log write, erase, flush, close and reopen failure handling passed")
