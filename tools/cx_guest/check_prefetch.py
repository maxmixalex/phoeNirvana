"""Replay the CX prefetch-abort vector through the linked retained observer.

The interrupted context is synthetic. This checks the recorded values and
exception return state, not the transfer that originally led to the fault.
Run on the assembled non-CAS RAM image.
"""

import argparse
import re
import struct
import zlib
from pathlib import Path

import unicorn as un
from unicorn import arm_const as arm

from cx_guest.boot import BASE, ROOT

SLOT = 0x90030F00
TTBR = 0xA4004000
STOP = 0x103A26E8
ABT_SP = 0x11F00000
FAULT_PC = 0xE59FF018
FRAME = 0x11EF0000


def stage_tags() -> tuple[int, int]:
    """Use the same journal tags as the linked guest and launcher reader."""
    tags = (ROOT / "src/cx64_boot/pn_cx_stage.h").read_text()
    words = dict(re.findall(r"PN_STAGE_BUILD_TAG([01])\s+(0x\w+)", tags))
    return int(words["0"], 16), int(words["1"], 16)


def verify(image: Path, w43: bool = False) -> None:
    build = (0x1D064074, 0x4358002B) if w43 else stage_tags()
    guest = image.read_bytes()
    assert struct.unpack_from("<I", guest, 0)[0] == FAULT_PC
    cpu = un.Uc(un.UC_ARCH_ARM, un.UC_MODE_ARM)
    cpu.ctl_set_cpu_model(arm.UC_CPU_ARM_926)
    cpu.mem_map(BASE, 0x02000000)
    cpu.mem_map(0xA4000000, 0x20000)
    cpu.mem_map(0x90030000, 4096)
    cpu.mem_write(BASE, guest)
    cpu.mem_write(0xA4000000, guest[:0xA80])
    cpu.mem_write(FRAME, struct.pack("<I", 0x10123454))
    for i in range(32):
        a = BASE + (i << 20)
        cpu.mem_write(TTBR + (a >> 20) * 4, struct.pack("<I", a | 0xC12))
    for index, address in ((0, 0xA4000000), (0x900, 0x90000000), (0xA40, 0xA4000000)):
        cpu.mem_write(TTBR + index * 4, struct.pack("<I", address | 0xC12))
    for reg, value in ((2, TTBR), (3, 3), (1, 0x5107F)):
        cpu.reg_write(arm.UC_ARM_REG_CP_REG, (15, 0, 0, reg, 0, 0, 0, value))

    raw = struct.pack("<14I", 0x54534E50, 0x00400001, 1, 31, *build, 65, *([0] * 7))
    crc = zlib.crc32(raw)
    initial = raw + struct.pack("<II", crc, crc ^ 0xFFFFFFFF | 1)
    banks = {0x13: 0x1002F460, 0x12: 0x1042A204, 0x1F: 0x1001F580}
    for mode in (*banks, 0x10):
        cpu.mem_write(SLOT, initial)
        for bank, lr in banks.items():
            cpu.reg_write(arm.UC_ARM_REG_CPSR, 0xC0 | bank)
            cpu.reg_write(arm.UC_ARM_REG_LR, lr)
            cpu.reg_write(arm.UC_ARM_REG_SP, FRAME - bank * 0x100)
        interrupted = 0x60000000 | mode
        abort = 0x60000097
        cpu.reg_write(arm.UC_ARM_REG_CPSR, abort)
        cpu.reg_write(arm.UC_ARM_REG_SPSR, interrupted)
        cpu.reg_write(arm.UC_ARM_REG_R3, 1)
        cpu.reg_write(arm.UC_ARM_REG_R11, FRAME)
        cpu.reg_write(arm.UC_ARM_REG_SP, ABT_SP)
        cpu.reg_write(arm.UC_ARM_REG_LR, FAULT_PC + 4)
        cpu.emu_start(0x0C, STOP, count=15000)
        assert cpu.reg_read(arm.UC_ARM_REG_PC) == STOP
        assert cpu.reg_read(arm.UC_ARM_REG_SP) == ABT_SP - 14 * 4
        assert cpu.reg_read(arm.UC_ARM_REG_LR) == FAULT_PC + 4
        assert cpu.reg_read(arm.UC_ARM_REG_CPSR) == abort
        assert cpu.reg_read(arm.UC_ARM_REG_SPSR) == interrupted
        assert cpu.reg_read(arm.UC_ARM_REG_R0) == 11
        for bank, lr in banks.items():
            cpu.reg_write(arm.UC_ARM_REG_CPSR, 0xC0 | bank)
            assert cpu.reg_read(arm.UC_ARM_REG_LR) == lr
            assert cpu.reg_read(arm.UC_ARM_REG_SP) == FRAME - bank * 0x100
        record = bytes(cpu.mem_read(SLOT, 64))
        fields = struct.unpack("<16I", record)
        assert fields[:8] == (0x54534E50, 0x00400001, 1, 32, *build, 55, 0x540B)
        assert fields[10:13] == (1, 65, FAULT_PC + 4)
        if w43:
            assert fields[8:10] == (0x5107F, TTBR) and fields[13] == abort
        else:
            assert fields[8:10] == (banks[0x1F if mode == 0x10 else mode], FRAME)
            assert fields[13] == interrupted
        assert fields[14] == zlib.crc32(record[:56])
        assert fields[15] == (fields[14] ^ 0xFFFFFFFF | 1)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    parser.add_argument("--w43", action="store_true", help="check a previous W43 build")
    args = parser.parse_args()
    verify(args.image, args.w43)
    print("CX native prefetch vector, retained record and banked registers passed")
