"""First-generation CX peripheral bindings for the non-CAS guest."""

import struct
from pathlib import Path

from cx_guest.boot import BASE, branch
from cx_guest.early import SOURCE, assemble

SSP = 0x1153F350
OPEN = 0x10019C04
CLOSE = 0x10019C28
GPIO = 0x10BEFEF8
BACKLIGHT = 0x10BEFB28
LEGACY = 0x10075470


def board_io(work: Path, out: Path) -> list[str]:
    expected = {
        OPEN: 0xE92D4008,
        OPEN + 8: branch(OPEN + 8, 0x10002558, True),
        CLOSE: 0xE59F3010,
        CLOSE + 20: branch(CLOSE + 20, 0x10002584),
        GPIO + 8: 0x1007546C,
        GPIO + 0x64: 0x12,
        GPIO + 0x70: 0x10008098,
        BACKLIGHT + 8: 0x1007546C,
        BACKLIGHT + 0x64: 0x1B,
        BACKLIGHT + 0x70: 0x10004E48,
        LEGACY: branch(LEGACY, 0x100753EC),
        0x10075414: 0x101,
    }
    with (work / "entry.bin").open("rb") as f:
        for site, word in expected.items():
            f.seek(site - BASE)
            if f.read(4) != struct.pack("<I", word):
                raise ValueError(f"unexpected peripheral driver at {site:#x}")
    code = assemble(out, SOURCE / "pn_cx_ssp.S", SSP, 0xB0, "pn_cx_ssp_open")
    return [
        "--load",
        hex(SSP),
        str(code),
        "--set32",
        hex(OPEN),
        hex(branch(OPEN, SSP)),
        "--set32",
        hex(CLOSE),
        hex(branch(CLOSE, SSP + 0x40)),
        "--set32",
        hex(GPIO + 8),
        hex(LEGACY),
        "--set32",
        hex(BACKLIGHT + 8),
        hex(LEGACY),
    ]
