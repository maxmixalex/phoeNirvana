"""Install bounded CX 4.5 resident NAND waits while generating host.pnrt."""

import subprocess
import zlib
from pathlib import Path

START = 0x1045FDDC
END = 0x104621B8

# Pin the callers, frame layouts, sample helper and error epilogues at build time.
ROUTINES = (
    (0x1045FD6C, 0x1045FE04, 0x875DCF58),
    (0x104611E8, 0x1046127C, 0x083F21D8),
    (0x10461670, 0x104616D4, 0x5A7503C3),
    (0x10461748, 0x10461938, 0x3F135A24),
    (0x104619C4, 0x10461B94, 0x33B8587C),
    (0x10462110, 0x10462210, 0x8D63F46E),
)
SLICES = (
    (START, 4),
    (0x104611F8, 8),
    (0x1046122C, 4),
    (0x1046123C, 20),
    (0x104618D4, 16),
    (0x10461B58, 16),
    (0x10462110, 64),
    (0x10462160, 8),
    (0x10462194, 4),
    (0x104621A4, 20),
)


def build_nand_wait(source: Path, output: Path) -> bytes:
    obj = output / "cx_nand_wait.o"
    elf = obj.with_suffix(".elf")
    binary = obj.with_suffix(".bin")
    subprocess.run(["arm-none-eabi-as", "-mcpu=arm926ej-s", source, "-o", obj], check=True)
    subprocess.run(
        [
            "arm-none-eabi-ld",
            f"-Ttext={START:#x}",
            "-e",
            "pn_cx_parameter_error",
            "-o",
            elf,
            obj,
        ],
        check=True,
    )
    subprocess.run(
        ["arm-none-eabi-objcopy", "-O", "binary", "-j", ".text", elf, binary],
        check=True,
    )
    return binary.read_bytes()


def install_nand_wait(image: bytearray, pages: dict[int, int], code: bytes) -> None:
    if len(code) != END - START:
        raise ValueError("unexpected CX NAND wait footprint")

    def offset(addr: int) -> int:
        return pages[addr & -4096] + (addr & 4095)

    for begin, end, crc in ROUTINES:
        if zlib.crc32(image[offset(begin) : offset(end - 1) + 1]) != crc:
            raise ValueError(f"unexpected CX NAND routine at {begin:#x}")
    for pc, size in SLICES:
        image[offset(pc) : offset(pc) + size] = code[pc - START : pc - START + size]


ECC = 0x10447EB0
WORDS = 0x10492010
PARITY = 0x10AD8834


def install_ecc_words(image: bytearray, pages: dict[int, int], output: Path) -> None:
    """Keep the original byte loop and tail in the CX private driver."""
    import struct

    def offset(addr: int) -> int:
        return pages[addr & -4096] + (addr & 4095)

    start, slot, parity = map(offset, (ECC, WORDS, PARITY))
    if zlib.crc32(image[start : start + 160]) != 0x47F27C3D:
        raise ValueError("unexpected resident ECC byte loop")
    table = image[parity : parity + 256]
    if any(
        table[i ^ j] != table[i] ^ table[j]
        for i in range(256)
        for j in (1, 2, 4, 8, 16, 32, 64, 128)
    ):
        raise ValueError("resident ECC table does not support lane folding")
    source = Path(__file__).resolve().parents[1] / "src/resident/pn_ecc_words.S"
    obj = output / "ecc_words.o"
    binary = obj.with_suffix(".bin")
    subprocess.run(
        [
            "arm-none-eabi-as",
            "-mcpu=arm926ej-s",
            "--defsym",
            f"PN_ECC_TABLE={PARITY}",
            "--defsym",
            f"PN_ECC_BYTES={ECC + 4}",
            "--defsym",
            f"PN_ECC_FINISH={ECC + 76}",
            source,
            "-o",
            obj,
        ],
        check=True,
    )
    subprocess.run(
        ["arm-none-eabi-objcopy", "-O", "binary", "-j", ".text", obj, binary],
        check=True,
    )
    code = binary.read_bytes()
    if not 0 < len(code) <= 512 or any(image[slot : slot + len(code)]):
        raise ValueError("unexpected resident ECC veneer slot")
    image[slot : slot + len(code)] = code
    struct.pack_into("<I", image, start, 0xEA000000 | ((WORDS - ECC - 8) // 4))
