"""Forward the real first-generation Bootdata journal through the 6.4 read service."""

import struct
import subprocess
from pathlib import Path

from cx_guest.board_io import LEGACY
from cx_guest.boot import BASE, BUILD, ROOT

SOURCE = ROOT / "src/bootdata"
CONTROL = 0x116C4000
RECORD_SERVICE = 0x10BF46AC


def bootdata(work: Path, out: Path) -> list[str]:
    """Use the original read-only CM service with first-generation NAND timings."""
    with (work / "entry.bin").open("rb") as f:
        for offset, expected in ((8, 0x1007546C), (0x64, 25), (0x70, 0x10016BB8)):
            f.seek(RECORD_SERVICE + offset - BASE)
            if f.read(4) != struct.pack("<I", expected):
                raise ValueError("unexpected 6.4 boot record service")
    elf = out.resolve() / "cx_bootdata.elf"
    binary = elf.with_suffix(".bin")
    subprocess.run(
        [
            *BUILD,
            f"-Wl,-T,{SOURCE / 'cx_bootdata.ld'}",
            SOURCE / "cx_bootdata.c",
            SOURCE / "cx_read_ready.S",
            "-o",
            elf,
        ],
        cwd=ROOT,
        check=True,
    )
    subprocess.run(["arm-none-eabi-objcopy", "-O", "binary", elf, binary], check=True)
    return [
        "--load",
        hex(CONTROL),
        str(binary),
        "--set32",
        hex(RECORD_SERVICE + 8),
        hex(LEGACY),
        "--set32",
        hex(RECORD_SERVICE + 0x70),
        hex(CONTROL),
    ]
