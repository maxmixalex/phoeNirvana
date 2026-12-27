"""Translate the first-generation hardware product field for a CX II guest."""

import struct
from pathlib import Path

from cx_guest.boot import BASE, branch

START = 0x116C6000
END = 0x116C9000
ASIC_USER_HI = 0x900A002C


def product_reads(image: bytes) -> list[tuple[int, int]]:
    """Match only the product field consumers in the guest driver.

    The paired serial register access uses both words and stays native. Never
    change any comparisons, branches, serial values or product decisions.
    """
    words = memoryview(image).cast("I")
    matches = []
    for i, ins in enumerate(words):
        if ins & 0xFFF00FFF != 0xE590080C:
            continue
        dest = (ins >> 12) & 15
        source = (ins >> 16) & 15
        if dest in (13, 15) or BASE + i * 4 == 0x100071E4:
            continue
        if not any(
            words[j] & 0xFFFFF000 == 0xE59F0000 | (source << 12)
            and (lit := j + 2 + (words[j] & 4095) // 4) < len(words)
            and words[lit] == 0x90140000
            for j in range(i - 1, max(i - 28, -1), -1)
        ):
            continue
        for j in range(i + 1, min(i + 14, len(words))):
            if words[j] == 0xE310061F | (dest << 16):
                break
            if words[j] & 0xFFFF0FFF == 0xE1A00A20 | dest:
                reg = (words[j] >> 12) & 15
                if any(w & 0xFFEF0FFF == 0xE200001F | (reg << 16) for w in words[j + 1 : j + 7]):
                    break
        else:
            continue
        matches.append((BASE + 4 * i, dest))
    return matches


def read_field(address: int, dest: int, resume: int, *, cm: bool = False) -> bytes:
    """Move ASIC_USER_HI[30:26] to CX II [24:20]. No stack or CPSR effects."""
    # CM identifies its family in bit 1 (2/3). CX II only recognizes the
    # corresponding CX editions (0/1). Preserve bit 0 and all other flags.
    mask = 0x1D if cm else 0x1F
    rd = dest << 12
    return struct.pack(
        "<7I",
        0xE59F0010 | rd,
        0xE5900000 | (dest << 16) | rd,
        0xE1A00D20 | rd | dest,
        0xE2000000 | mask | (dest << 16) | rd,
        0xE1A00A00 | rd | dest,
        branch(address + 20, resume),
        ASIC_USER_HI,
    )


def flags(work: Path, out: Path) -> list[str]:
    sites = product_reads((work / "entry.bin").read_bytes())
    if len(sites) != 293:
        raise ValueError(f"unexpected 6.4 product read layout ({len(sites)})")
    blob = bytearray()
    file = out / "board-flags.bin"
    args = ["--load", hex(START), str(file)]
    for pc, dest in sites:
        address = START + len(blob)
        blob.extend(read_field(address, dest, pc + 4))
        args += ["--set32", hex(pc), hex(branch(pc, address))]
    if START + len(blob) > END:
        raise ValueError("out of board driver space")
    file.write_bytes(blob)
    return args
