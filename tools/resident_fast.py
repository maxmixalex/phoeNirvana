"""Shared ARM926 NAND correction and interrupt polls for private RAM services."""

import struct
import subprocess
import zlib
from pathlib import Path
from typing import NamedTuple

from resident_pages import BASE, limits, map_poll

SRC = Path(__file__).resolve().parents[1] / "src"


class Ecc(NamedTuple):
    loop: int
    helper: int
    ram: int
    parity: int
    original: int


CM_ECC = Ecc(0x1036F8E8, 0x1153BD00, 0x11000000, 0x108AACC0, 0xE6D477D9)
CX_ECC = Ecc(0x10447EB0, 0x10492010, 0x13000000, 0x10AD8834, 0x47F27C3D)


def branch(src: int, dest: int, *, link: bool = False) -> int:
    delta = dest - src - 8
    if delta & 3 or not -(1 << 25) <= delta < (1 << 25):
        raise ValueError("invalid resident branch")
    return (0xEB000000 if link else 0xEA000000) | ((delta // 4) & 0xFFFFFF)


def extract(obj: Path, section: str) -> bytearray:
    binary = obj.with_suffix(".bin")
    subprocess.run(
        ["arm-none-eabi-objcopy", "-O", "binary", "-j", section, obj, binary],
        check=True,
    )
    return bytearray(binary.read_bytes())


def install_ecc_words(image: bytearray, pages: dict[int, int], output: Path, *, cx: bool) -> None:
    """One loop and one column table convention for both FlashFX layouts."""
    profile = CX_ECC if cx else CM_ECC
    loop, helper, ram, parity, original = profile

    def offset(addr: int) -> int:
        return pages[addr & -4096] + (addr & 4095)

    start = offset(loop)
    slot = offset(helper) if cx else helper - BASE
    old = image[start : start + 160]
    if zlib.crc32(old) != original:
        raise ValueError("unexpected resident ECC byte loop")
    table = image[offset(parity) : offset(parity) + 256]
    if any(
        table[i ^ j] != table[i] ^ table[j]
        for i in range(256)
        for j in (1, 2, 4, 8, 16, 32, 64, 128)
    ):
        raise ValueError("resident ECC table does not support lane folding")
    # Byte fallback and finish use the original ARM frame. The smaller
    # host has no spare private code page. Its displaced fallback moves
    # into the reserved gateway tail and retains the same literal offset.
    fallback = loop if cx else helper + 0x120
    finish = loop + 76
    obj = output / ("ecc_words.o" if cx else "ecc_words_cm.o")
    subprocess.run(
        [
            "arm-none-eabi-as",
            "-mcpu=arm926ej-s",
            "--defsym",
            f"PN_ECC_RAM={ram}",
            "--defsym",
            f"PN_ECC_TABLE={parity}",
            "--defsym",
            f"PN_ECC_BYTES={fallback + 4}",
            "--defsym",
            f"PN_ECC_FINISH={finish}",
            SRC / "resident/pn_ecc_words.S",
            "-o",
            obj,
        ],
        check=True,
    )
    code = extract(obj, ".text")
    if not 0 < len(code) <= 0x120 or any(image[slot : slot + 512]):
        raise ValueError("unexpected resident ECC veneer slot")

    if not cx:
        # Keep all 16 iterations in the cached RX page. Only the setup
        # and final lane reduction execute on the uncached gateway page.
        syms = subprocess.check_output(["arm-none-eabi-nm", "-S", obj], text=True)
        begin, size, _, _ = next(
            line.split() for line in syms.splitlines() if line.endswith(" pn_ecc_block")
        )
        at, n = int(begin, 16), int(size, 16)
        if n + 8 != finish - loop or at + n > len(code):
            raise ValueError("private ECC hot loop exceeds paired byte extent")
        image[start + 4 : start + 4 + n] = code[at : at + n]
        struct.pack_into("<I", image, start + 4 + n, branch(loop + 4 + n, helper + at + n))
        code[at : at + n] = bytes(n)
        struct.pack_into("<I", code, at, branch(helper + at, loop + 4))
        struct.pack_into("<I", old, 76, branch(fallback + 76, finish))
        image[fallback - BASE : fallback - BASE + len(old)] = old
    image[slot : slot + len(code)] = code
    struct.pack_into("<I", image, start, branch(loop, helper))


class Fifo(NamedTuple):
    address: int
    port: int  # frame offset, zero for register arguments
    slot: int
    original: int


class Loops(NamedTuple):
    copies: tuple[int, int]
    hamming: int
    lock: int
    read_fifo: int
    groups: int
    interleave: int
    writes: tuple[Fifo, ...]


CM_LOOPS = Loops(
    (0x1037EF30, 0x103AFF20),
    0x10390610,
    0x11E000F8,
    0x10388F64,
    0x103B4E68,
    0x1036FA08,
    (
        Fifo(0x10389528, 8, 12, 0x747937CC),
        Fifo(0x10389750, 12, 8, 0x8C71FEE2),
    ),
)
CX_LOOPS = Loops(
    (0x10457470, 0x104891D4),
    0x10468EB8,
    0x131000F8,
    0x10461710,
    0x1048F25C,
    0x10447FD0,
    (
        Fifo(0x10461BE0, 0, 0, 0x13E88D66),
        Fifo(0x10461F90, 16, 12, 0x8F738CCA),
    ),
)


def install_resident_fast(
    image: bytearray, pages: dict[int, int], output: Path, *, cx: bool
) -> None:
    """Apply shared code only to the mapped resident, never to the guest OS."""
    install_ecc_words(image, pages, output, cx=cx)
    profile = CX_LOOPS if cx else CM_LOOPS
    obj = output / "pn_resident_loops.o"
    subprocess.run(
        ["arm-none-eabi-as", "-mcpu=arm926ej-s", SRC / "resident/pn_resident_loops.S", "-o", obj],
        check=True,
    )

    def replace(pc: int, size: int, before: int, code: bytearray) -> None:
        start = pages[pc & -4096] + pc % 4096
        last = pc + size - 1
        if (
            pages[last & -4096] + last % 4096 != start + size - 1
            or zlib.crc32(image[start : start + size]) != before
            or not 0 < len(code) <= size
        ):
            raise ValueError(f"unexpected resident service at {pc:#x}")
        image[start : start + len(code)] = code

    copy = extract(obj, ".pn_copy")
    if len(copy) != 0x220:
        raise ValueError("wrong unaligned copy destination")
    for addr in profile.copies:
        replace(addr, 0x5C0, 0xAB68D908, copy[:0x1B4])
    groups = extract(obj, ".pn_groups")
    if len(groups) != 288:
        raise ValueError("dirty group callback moved")
    replace(profile.groups, 36, 0xCF6490AE, groups[:36])
    replace(profile.groups + 204, 84, 0x472D42F5, groups[204:])
    replace(profile.interleave, 416, 0x2007803E, extract(obj, ".pn_interleave"))
    replace(profile.read_fifo, 44, 0x20CBE919, extract(obj, ".pn_read_fifo"))
    # These routines share the actual FIFO accesses. Only the compiler's
    # frame slots and the register/stack calling conventions differ.
    for addr, port, index, crc in profile.writes:
        section = f".pn_stack_{port}_{index}" if port else ".pn_write_fifo"
        replace(addr, 72 if port else 44, crc, extract(obj, section))
    replace(profile.hamming, 0x108, 0xD0B803B6, extract(obj, ".pn_hamming"))
    replace(profile.lock, 32, 0xFA29DCD7, extract(obj, ".pn_lock"))


def install_cm_poll(image: bytearray, output: Path) -> None:
    """Bind the same private poll and native progress functions used on CX."""
    si3 = SRC / "si3_runtime"
    dest = 0x1153BB00
    if (
        zlib.crc32(image[0x1539448:0x1539590]) != 0x3C64EE8C
        or zlib.crc32(image[0x1539888:0x153994C]) != 0xAA897A52
        or any(image[dest - BASE : CM_ECC.helper - BASE])
    ):
        raise ValueError("unexpected CM window or occupied gateway tail")
    elf = output / "cm_poll.elf"
    subprocess.run(
        [
            "arm-none-eabi-gcc",
            "-mcpu=arm926ej-s",
            "-marm",
            "-Os",
            "-nostdlib",
            "-ffreestanding",
            "-ffunction-sections",
            "-fdata-sections",
            "-DPN_SI3_RESIDENT",
            "-DPN_NEST_RUNTIME",
            "-DPN_SI34_NATIVE_WINDOWS",
            "-DPN_CM31_GUARD_MARKER=0x11715f5cu",
            "-DPN_IRQ_PROBE",
            "-DPN_SI3_BOOT_PROGRESS",
            "-Wl,--gc-sections",
            f"-Wl,-T,{si3 / 'cm_poll.ld'}",
            "-Wl,--defsym=pnsg_request=0x11539a04,--defsym=pnna_tick=0x116d5bc8",
            si3 / "native_window.S",
            si3 / "native_window.c",
            "-o",
            elf,
        ],
        check=True,
    )
    symbols = subprocess.check_output(["arm-none-eabi-nm", elf], text=True)
    names = {
        row[2]: int(row[0], 16) for line in symbols.splitlines() if len(row := line.split()) == 3
    }
    code = extract(elf, ".poll")
    if not all(
        dest <= names[name] < dest + len(code) for name in ("pnsg_window_due", "mount_progress")
    ):
        raise ValueError("unexpected CM foreground callback layout")
    image[dest - BASE : dest - BASE + len(code)] = code
    # Native owner, preemption, power check and watchdog service all stay
    # paired to the original CM image. Replace the old every-eighth draw.
    for pc, target in (
        (0x11539894, names["pnsg_window_due"]),
        (0x115394B0, names["mount_progress"]),
    ):
        struct.pack_into("<I", image, pc - BASE, branch(pc, target, link=True))
    struct.pack_into("<I", image, 0x115394B4 - BASE, branch(0x115394B4, 0x11539528))
    map_poll(image, limits(False)[0] - BASE, cx=False)
