"""Exercise both RAM hooks and the actual r2023 keypad and touchpad syscalls."""

import struct

import unicorn as uc
from cx_guest.boot import BASE, branch
from guest_keypad import APP_CALL, CAS, COMPAT_RETURN, NON_CAS
from unicorn import arm_const as arm


def check_keypad(cm: bytes, other: bytes) -> None:
    """Run the first-generation case, with only the manufacturing query stubbed."""
    stage = 0x11500298
    resource = cm[stage - BASE : stage - BASE + 206320]
    for image, layout, index, table in (
        (cm, CAS, 49, 0x11531318),
        (other, NON_CAS, 47, 0x11530750),
    ):
        cpu = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_ARM)
        cpu.ctl_set_cpu_model(arm.UC_CPU_ARM_926)
        cpu.mem_map(BASE, 32 << 20)
        cpu.mem_write(BASE, image)
        cpu.mem_write(stage, resource)
        cpu.mem_map(0x900A0000, 4096)
        cpu.mem_write(0x900A0000, struct.pack("<I", 0x10000101))
        cpu.reg_write(arm.UC_ARM_REG_SP, 0x11E00000)
        stop = 0x11F00000

        def word(address: int, cpu: uc.Uc = cpu) -> int:
            return int.from_bytes(cpu.mem_read(address, 4), "little")

        start, _, invoke = layout
        assert word(COMPAT_RETURN) == 0x08BD8010 and word(APP_CALL) == 0xE12FFF33
        cpu.reg_write(arm.UC_ARM_REG_R2, 0x11502000)
        cpu.emu_start(start, start + 44, count=12)
        assert cpu.reg_read(arm.UC_ARM_REG_R2) == 0x11502000
        assert word(APP_CALL) == branch(APP_CALL, invoke, True)
        # Run the PRG relocation loop, stopping before its main entry.
        cpu.emu_start(stage + 4, stage + 0xB4, count=100000)
        assert cpu.reg_read(arm.UC_ARM_REG_PC) == stage + 0xB4
        # Set up the table as selected by ut_os_version, with Synaptics flags.
        cpu.mem_write(0x11531DE0, struct.pack("<I", index))
        cpu.mem_write(0x11501330, struct.pack("<I", table))
        cpu.mem_write(0x100115FC, struct.pack("<II", 0xE3A00000, 0xE12FFF1E))
        assert word(table + 59 * 4) == 0
        touch = bytes(cpu.mem_read(table + 75 * 4, 8))
        cpu.reg_write(arm.UC_ARM_REG_LR, stop)
        cpu.emu_start(0x1150322C, stop, count=100)
        assert cpu.reg_read(arm.UC_ARM_REG_PC) == stop
        assert word(word(table + 59 * 4)) == 4
        assert bytes(cpu.mem_read(0x1153225C, 8)) == touch
        assert (word(table + 75 * 4), word(table + 76 * 4)) == (0x11502D68, 0x11502D88)
