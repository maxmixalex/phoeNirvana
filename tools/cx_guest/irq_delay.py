"""Preserve two device delays on a high-level interrupt stack."""

import struct
from pathlib import Path

from cx_guest.boot import BASE, branch
from cx_guest.early import CURRENT, assemble

SOURCE = Path(__file__).resolve().parents[2] / "src/cx64_boot"
DELAY = 0x116C3100
SLEEP = 0x1042926C
# One tail call belongs to the logger. Keep that entire wrapper intact.
SITES = ((0x100AE6C0, False), (0x100FBC1C, True))


def irq_delay(work: Path, out: Path) -> list[str]:
    with (work / "entry.bin").open("rb") as f:
        for address, link in SITES:
            f.seek(address - BASE)
            if f.read(4) != struct.pack("<I", branch(address, SLEEP, link)):
                raise ValueError(f"unexpected guest sleep call at {address:#x}")
    code = assemble(
        out, SOURCE / "pn_cx_delay.S", DELAY, 256, "pn_cx_delay", f"pn_current_thread={CURRENT:#x}"
    )
    args = ["--load", hex(DELAY), str(code)]
    for address, link in SITES:
        args += ["--set32", hex(address), hex(branch(address, DELAY, link))]
    return args
