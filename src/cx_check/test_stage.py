"""Run the packaged CX RAM probe with simulated Ndless file and allocation calls."""

import argparse
import struct
from pathlib import Path

import unicorn as un
from unicorn import arm_const as arm

CODE = 0x11000000
STACK = 0x11800000
BUFFER = 0x12100000
RETURN = CODE + 0xF000
PATH = "/documents/test folder/cxstage.tns"


def exercise(file: bytes, case: str) -> str:
    vm = un.Uc(un.UC_ARCH_ARM, un.UC_MODE_ARM)
    vm.ctl_set_cpu_model(arm.UC_CPU_ARM_926)
    vm.mem_map(CODE, 65536, un.UC_PROT_READ | un.UC_PROT_EXEC)
    vm.mem_write(CODE, file[36:])
    vm.mem_map(STACK, 65536)
    vm.mem_write(STACK, struct.pack("<I", STACK + 32))
    vm.mem_write(STACK + 32, PATH.encode() + b"\0")
    vm.reg_write(arm.UC_ARM_REG_CPSR, 0x10 if case == "user" else 0x13)
    vm.reg_write(arm.UC_ARM_REG_R0, 1)
    vm.reg_write(arm.UC_ARM_REG_R1, STACK)
    vm.reg_write(arm.UC_ARM_REG_SP, STACK + 64000)
    vm.reg_write(arm.UC_ARM_REG_LR, RETURN)
    size = pos = 0
    active = False
    dialogs = []

    def trap(cpu: un.Uc, n: int, _: object) -> None:
        nonlocal active, size, pos
        assert n == 2
        pc = cpu.reg_read(arm.UC_ARM_REG_PC)
        swi = int.from_bytes(cpu.mem_read(pc - 4, 3), "little")
        a, b, c, d = (
            cpu.reg_read(r)
            for r in (arm.UC_ARM_REG_R0, arm.UC_ARM_REG_R1, arm.UC_ARM_REG_R2, arm.UC_ARM_REG_R3)
        )
        result = 0
        if swi in (0x20000C, 0x200002):
            result = 1
        elif swi in (0x200009, 14):
            pass
        elif swi == 30:
            assert not active and not size
            dialogs.append(
                bytes(cpu.mem_read(c, 192)).decode("utf-16-le", errors="ignore").split("\0")[0]
            )
        elif swi == 0:
            assert (
                bytes(cpu.mem_read(a, len(PATH) + 1)) == PATH.encode() + b"\0"
                and bytes(cpu.mem_read(b, 3)) == b"rb\0"
            )
            assert not active
            active = True
            result = 17
        elif swi == 3:
            assert active and a == 17
            active = False
            result = int(case == "close")
        elif swi == 33:
            assert active and a == 17 and b == 0 and c in (2, 0)
            pos = len(file) if c == 2 else 0
        elif swi == 89:
            assert active and a == 17
            result = pos
        elif swi == 5:
            assert not size and a - 4095 in (23 << 20, 12 << 20)
            if case != "none" and (case != "fragment" or a - 4095 == 12 << 20):
                size = a - 4095
                cpu.mem_map(BUFFER, size, un.UC_PROT_READ | un.UC_PROT_WRITE)
                result = BUFFER - 4
        elif swi == 6:
            assert size and a == BUFFER - 4
            if case in ("normal", "fragment"):
                assert (
                    int.from_bytes(cpu.mem_read(BUFFER + size - 4096, 4), "little")
                    == (size - 4096) // 4 + 1
                )
            cpu.mem_unmap(BUFFER, size)
            size = 0
        elif swi == 1:
            assert active and d == 17 and pos == 0 and b == 1 and a == BUFFER and c == len(file)
            cpu.mem_write(a, file)
            result = c - int(case == "short")
            pos += result
        else:
            raise ValueError(f"unexpected syscall {swi}")
        cpu.reg_write(arm.UC_ARM_REG_R0, result)

    vm.hook_add(un.UC_HOOK_INTR, trap)
    vm.emu_start(CODE, RETURN, count=500000)
    assert (
        vm.reg_read(arm.UC_ARM_REG_PC) == RETURN and not active and not size and len(dialogs) == 1
    )
    return dialogs[0]


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("app", type=Path)
    app = parser.parse_args().app.read_bytes()
    assert struct.unpack_from("<4s8I", app) == (b"Zehn", 1, len(app), 0, 1, 0, len(app), 0, 268)
    for case, prefix in (
        ("normal", "23 MiB OK"),
        ("fragment", "12 MiB OK"),
        ("none", "No 12 MiB"),
        ("short", "Could not read"),
        ("close", "Could not read"),
        ("user", "RAM mapping"),
    ):
        result = exercise(app, case)
        assert result.startswith(prefix), result
        print(case, result)
