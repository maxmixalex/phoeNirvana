"""Verify both CM and CX field mappings for all hardware values on an ARM926."""

import struct
from itertools import product

import unicorn as un
from unicorn import arm_const as arm

from cx_guest.board_flags import ASIC_USER_HI, EXACT, START, read_field


def verify() -> None:
    cpu = un.Uc(un.UC_ARCH_ARM, un.UC_MODE_ARM)
    cpu.ctl_set_cpu_model(arm.UC_CPU_ARM_926)
    cpu.mem_map(START, 4096)
    cpu.mem_map(ASIC_USER_HI & ~4095, 4096, un.UC_PROT_READ)
    registers = [arm.UC_ARM_REG_R0 + i for i in range(13)] + [arm.UC_ARM_REG_SP, arm.UC_ARM_REG_LR]
    originals = [0x12000180 + 4 * i for i in range(15)]
    for cm, extra in product((False, True), (0, 1, EXACT)):
        for index in (*range(13), 14):
            address = START + index * 32 + ((int(cm) * 3 + extra) * 512)
            target = START + 0xF00
            cpu.mem_write(address, read_field(address, index, target, cm=cm, extra=extra))
            for value in range(32):
                cpu.mem_write(ASIC_USER_HI, struct.pack("<I", (value << 26) | 0x83FFFFFF))
                cpu.reg_write(arm.UC_ARM_REG_CPSR, 0xA00000D3)
                for reg, before in zip(registers, originals, strict=True):
                    cpu.reg_write(reg, before)
                cpu.emu_start(address, target, count=8)
                assert cpu.reg_read(arm.UC_ARM_REG_PC) == target
                assert cpu.reg_read(arm.UC_ARM_REG_CPSR) == 0xA00000D3
                expected = originals.copy()
                expected[index] = ((value & ~2 if cm else value) | extra) << 20
                assert [cpu.reg_read(reg) for reg in registers] == expected


if __name__ == "__main__":
    verify()
    print("CM and CX flags verified on ARM926 for all values and destination registers")
