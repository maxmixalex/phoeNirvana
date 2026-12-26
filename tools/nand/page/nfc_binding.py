# SPDX-License-Identifier: MIT
"""Describe the stock read driver reached from an Ndless read_nand entry.

Input is a local first-generation colour OS RAM dump after the filesystem
starts. Report addresses only. No RAM changes, device access or binary edits.
"""

import argparse
import struct
from collections.abc import Iterator
from pathlib import Path

BASE = 0x10000000


class Stock:
    def __init__(self, ram: bytes):
        self.ram = ram

    def word(self, address: int) -> int:
        offset = address - BASE
        if address % 4 or not 0 <= offset <= len(self.ram) - 4:
            raise ValueError(f"not an aligned word in the image: {address:#x}")
        return int(struct.unpack_from("<I", self.ram, offset)[0])

    def calls(self, start: int, length: int) -> Iterator[int]:
        for pc in range(start, start + length, 4):
            insn = self.word(pc)
            if insn >> 24 == 0xEB:
                target = pc + 8 + 4 * (((insn & 0xFFFFFF) ^ 0x800000) - 0x800000)
                if BASE <= target <= BASE + len(self.ram) - 4:
                    yield target

    def literals(self, start: int, length: int) -> Iterator[int]:
        for pc in range(start, start + length, 4):
            insn = self.word(pc)
            if insn & 0xFF7F0000 == 0xE51F0000:
                delta = insn & 0xFFF
                literal = pc + 8 + (delta if insn & 0x800000 else -delta)
                if not literal % 4 and BASE <= literal <= BASE + len(self.ram) - 4:
                    yield self.word(literal)

    def command(self, page: int) -> int:
        # The logical reader allocates a main+spare buffer and submits
        # the same 0x3EC request as the physical exporter, then corrects ECC.
        for pc in range(page, page + 0x90, 4):
            if self.word(pc) & 0xFFFF0FFF != 0xE3A00FFB:
                continue
            for target in self.calls(pc, 0x60):
                if (
                    self.word(target) == 0xE3500000
                    and self.word(target + 4) == 0x13510000
                    and self.word(target + 32) == 0xE2800020
                ):
                    return target
        raise ValueError("no direct physical read dispatch")

    def active(self, page: int) -> tuple[int, int]:
        for value in self.literals(page, 0x30):
            if value % 4 or not BASE <= value <= BASE + len(self.ram) - 4:
                continue
            device = self.word(value)
            if device % 4 or not BASE <= device <= BASE + len(self.ram) - 0x68:
                continue
            if (
                self.word(device + 0x34) != 0x5F63666E
                or self.word(device + 0x38) & 0xFFFFFF != 0x6266
            ):
                continue
            if self.word(device + 0x3C) != device or self.word(device + 0x40) != 0x494F4452:
                continue
            if tuple(self.word(device + i) for i in range(0x58, 0x68, 4)) != (
                11,
                64,
                64,
                1024,
            ):
                continue
            return value, device
        raise ValueError("no active nfc_fb device")

    def driver(self, device: int) -> tuple[int, int, int]:
        get = self.word(device + 8)
        cb = self.word(device + 0x44)
        if self.word(get) != 0xE59F0000 or self.word(get + 8) != device:
            raise ValueError("unsupported device handle ABI")
        if self.word(cb + 8) != 0xE92D41F0:
            raise ValueError("unsupported callback ABI")
        # This path checks buffer length, loads the physical byte offset
        # from args[3] and calls the controller reader.
        for pc in range(cb, cb + 0x300, 4):
            if self.word(pc) & 0xFFF0FFFF != 0xE590100C:
                continue
            for fn in self.calls(pc + 4, 4):
                if self.word(fn) != 0xE92D4070:
                    continue
                constants = set(self.literals(fn, 0x18))
                if {device, 0x81280000} <= constants:
                    return get, cb, fn
        raise ValueError("unsupported controller ABI")

    def binding(self, read_nand: int) -> tuple[int, ...]:
        candidates = set()
        for page in self.calls(read_nand, 0x350):
            if self.word(page) != 0xE92D4FF0:
                continue
            try:
                active, device = self.active(page)
                submit = self.command(page)
                get, cb, fn = self.driver(device)
            except ValueError:
                continue
            candidates.add((self.word(BASE + 32), submit, get, cb, fn, active, device))
        if len(candidates) != 1:
            raise ValueError("unrecognized or ambiguous NAND ABI")
        return candidates.pop()


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("ram", type=Path)
    cli.add_argument(
        "read_nand",
        type=lambda a: int(a, 0),
        help="entry address from the matching Ndless SDK table",
    )
    args = cli.parse_args()
    try:
        record = Stock(args.ram.read_bytes()).binding(args.read_nand)
    except (OSError, ValueError) as e:
        cli.error(str(e))
    print(", ".join(f"0x{val:08x}" for val in record))
