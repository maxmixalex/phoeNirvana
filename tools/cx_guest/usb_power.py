"""Install first-generation USB power services before the native TDI driver runs."""

import struct
from pathlib import Path

from cx_guest.boot import BASE, ROOT, branch
from cx_guest.early import assemble

START = 0x1153EB00
LIMIT = 0x1153EE00
QUERY = 0x10001EE0
SET = 0x10001F10
PRIMARY = 0x10489D40


def install_usb_power(image: bytearray, out: Path) -> None:
    """Replace both CX II service wrappers, including suspend and OTG callers."""
    code = assemble(
        out,
        ROOT / "src/compat/pn_usb_power.S",
        START,
        LIMIT - START,
        "pn_usb_power_state",
    ).read_bytes()
    if len(image) < LIMIT - BASE or any(image[START - BASE : LIMIT - BASE]):
        raise ValueError("USB PMU provider overlaps guest runtime")
    for pc, op, entry in ((QUERY, 1014, START), (SET, 1013, START + 0x90)):
        if (
            struct.unpack_from("<I", image, pc - BASE)[0] != 0xE59F3024
            or struct.unpack_from("<I", image, pc + 0x2C - BASE)[0] != op
        ):
            raise ValueError(f"unexpected USB power service at {pc:#x}")
        struct.pack_into("<I", image, pc - BASE, branch(pc, entry))
    if struct.unpack_from("<8I", image, PRIMARY - BASE - 12) != (
        0xE92D4008,
        branch(PRIMARY - 8, 0x109E1ED8, True),
        0xE3A00000,
        branch(PRIMARY, 0x109E2398, True),
        branch(PRIMARY + 4, 0x109E2308, True),
        branch(PRIMARY + 8, 0x109E1F60, True),
        0xE3A00000,
        0xE8BD8008,
    ):
        raise ValueError("unexpected USB driver initialization")
    struct.pack_into("<I", image, PRIMARY - BASE, branch(PRIMARY, START + 0x160))
    image[START - BASE : START - BASE + len(code)] = code
