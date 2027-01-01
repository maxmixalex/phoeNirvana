"""Translate the first-generation hardware product field for a CX II guest."""

import re
import struct
from pathlib import Path

from cx_guest.boot import BASE, branch

START = 0x116C6000
END = 0x116C9000
ASIC_USER_HI = 0x900A002C
DESCRIPTOR = 0x100071D0  # guest linker symbol ID, resolved separately for each OS
EXACT = 2  # Firebird CX II product 0x1e0, separate from the CAS flag


def product_reads(image: bytes) -> list[tuple[int, int]]:
    """Match only the product field consumers in the guest driver.

    The paired serial register access uses both words and stays native. Never
    change any comparisons, branches, serial values or product decisions.
    """
    words = memoryview(image).cast("I")
    matches = []
    # Search the fixed bytes in C before inspecting nearby ARM words.
    # The first and final bytes cannot overlap a second candidate.
    for candidate in re.finditer(rb"\x0c.[\x90-\x9f]\xe5", image, re.DOTALL):
        if candidate.start() % 4:
            continue
        i = candidate.start() // 4
        ins = words[i]
        if ins & 0xFFF00FFF != 0xE590080C:
            continue
        dest = (ins >> 12) & 15
        source = (ins >> 16) & 15
        # The serial pair precedes the same product-field extraction but
        # also returns two ID words. It moves between early CX II builds.
        paired = i > 0 and words[i - 1] & 0xFFFF0FFF == 0xE5900808 | (source << 16)
        if dest in (13, 15) or paired:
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


def read_field(address: int, dest: int, resume: int, *, cm: bool = False, extra: int = 0) -> bytes:
    """Move ASIC_USER_HI[30:26] to CX II [24:20]. No stack or CPSR effects."""
    # Bit 1 denotes CM on first-generation hardware. The virtual CX II
    # assigns it to Exact arithmetic. Bit 0 still identifies a CAS model.
    if extra not in (0, 1, EXACT):
        raise ValueError("inconsistent guest arithmetic flags")
    mask = 0x1D if cm else 0x1F
    rd = dest << 12
    ins = [
        (0xE59F0014 if extra else 0xE59F0010) | rd,
        0xE5900000 | (dest << 16) | rd,
        0xE1A00D20 | rd | dest,
        0xE2000000 | mask | (dest << 16) | rd,
    ]
    if extra:
        ins.append(0xE3800000 | extra | (dest << 16) | rd)
    ins.append(0xE1A00A00 | rd | dest)
    ins.extend((branch(address + 4 * len(ins), resume), ASIC_USER_HI))
    return struct.pack(f"<{len(ins)}I", *ins)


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
