"""First-generation CX peripheral bindings for the non-CAS guest."""

import struct
from pathlib import Path

from cx_guest.boot import BASE, branch
from cx_guest.early import SOURCE, assemble

CLOCK_GATE = 0x116C3200
ON_LEVEL = 0x10001F40
CLOCK_QUERY = 0x100024D4
CLOCK_ENABLE = 0x10002558
SSP = 0x1153F350
OPEN = 0x10019C04
CLOSE = 0x10019C28
GPIO = 0x10BEFEF8
BACKLIGHT = 0x10BEFB28
LEGACY = 0x10075470


def board_io(work: Path, out: Path) -> list[str]:
    expected = {
        ON_LEVEL: 0xE59F3024,
        ON_LEVEL + 0x2C: 1034,
        ON_LEVEL + 0x20: 0xE59D000C,
        CLOCK_QUERY: 0xE59F3024,
        CLOCK_QUERY + 0x2C: 1003,
        CLOCK_ENABLE: 0xE59F3020,
        CLOCK_ENABLE + 0x28: 1002,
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
    clock = assemble(out, SOURCE / "pn_cx_gate_clock.S", CLOCK_GATE, 0x100, "pn_cx_clock_query")
    return [
        "--load",
        hex(CLOCK_GATE),
        str(clock),
        "--set32",
        hex(ON_LEVEL),
        hex(branch(ON_LEVEL, CLOCK_GATE + 0x90)),
        "--set32",
        hex(CLOCK_QUERY),
        hex(branch(CLOCK_QUERY, CLOCK_GATE)),
        "--set32",
        hex(CLOCK_ENABLE),
        hex(branch(CLOCK_ENABLE, CLOCK_GATE + 0x30)),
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
