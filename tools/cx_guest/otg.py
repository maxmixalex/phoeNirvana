"""Route 6.4 OTG event and idle queries to first-generation hardware."""

import struct
from pathlib import Path

from cx_guest.boot import BASE, branch
from cx_guest.early import SOURCE, assemble

OTG = 0x1153F000


def usb(work: Path, out: Path) -> list[str]:
    # The CX II companion port toggles an Aladdin-specific GPIO multiplexer.
    # CX boards do not have it. Leave the host's GPIO routing alone.
    changes = {
        0x10320828: (0xE3A0032D, 0xE12FFF1E),
        0x10320FCC: (0xE591C080, branch(0x10320FCC, OTG + 0x180)),
        # BSE, BSV, ASV, AVV, ID now occupy OTGSC bits 12..8.
        0x10320FD4: (0xE1A0482C, 0xE1A0462C),
        0x10320FD8: (0xE1A078AC, 0xE1A075AC),
        0x10320FDC: (0xE1A0892C, 0xE1A0852C),
        0x10320FE0: (0xE1A0A9AC, 0xE1A0A4AC),
        0x10320FE4: (0xE1A09AAC, 0xE1A0942C),
        0x10321010: (0xE20C682F, 0xE20C6C1F),
        0x10321134: (0xE593E080, branch(0x10321134, OTG + 0x100)),
        0x103211E4: (0xE59CE080, branch(0x103211E4, OTG + 0x140)),
        0x10321244: (0xE3A0320B, branch(0x10321244, OTG)),
        0x10321340: (0x05930080, branch(0x10321340, OTG + 0x1C0) & 0x0FFFFFFF),
        0x10321348: (0x01A00AA0, 0x01A00420),
    }
    # Five cradle power log messages sample controller 1. In each case
    # the next instruction loads LR with the format string, so BL is safe.
    for site, request, load in (
        (0x1061C32C, 0xE596C080, 0xE59FE05C),
        (0x1061C364, 0xE596C080, 0xE59FE030),
        (0x1061C3B4, 0xE596C080, 0xE59FE064),
        (0x1061C3F4, 0xE596C080, 0xE59FE030),
        (0x1061C624, 0xE591C080, 0xE59FE0EC),
    ):
        with (work / "entry.bin").open("rb") as f:
            f.seek(site - BASE + 4)
            if f.read(4) != struct.pack("<I", load):
                raise ValueError(f"unexpected cradle message at {site:#x}")
        changes[site] = (request, branch(site, OTG + 0x200, True))
    code = assemble(out, SOURCE / "pn_cx_otg.S", OTG, 0x240, "pn_cx_otg_busy")
    args = ["--load", hex(OTG), str(code)]
    with (work / "entry.bin").open("rb") as f:
        for site, (old, new) in changes.items():
            f.seek(site - BASE)
            if f.read(4) != struct.pack("<I", old):
                raise ValueError(f"unrecognized OTG interface at {site:#x}")
            args += ["--set32", hex(site), hex(new)]
    return args
