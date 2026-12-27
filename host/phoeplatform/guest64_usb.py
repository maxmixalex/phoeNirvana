"""6.4.0.74 root hub and USB host transitions on first-generation controllers."""

import struct

from .guest64_sync import Patch


def patch_usb_host(patch: Patch, noncas: bool) -> None:
    """Bind both guest editions before generating the guest runtime stream."""
    hub = 0x10A11BEC if noncas else 0x10A79990
    board = 0x109E1EDC if noncas else 0x10A49C80
    bus = 0x10489C58 if noncas else 0x1048AC78

    def change(pc: int, old: int, new: int, name: str) -> None:
        patch(pc, struct.pack("<I", old), struct.pack("<I", new), name)

    # The host still submits root requests when HCSPARAMS.N_PORTS is zero.
    # Bind the real zero-port descriptor, callback table, owner and timer.
    # Keep the null descriptor exit. The descriptor writer handles zero and
    # both port operations then reject out-of-range indices before dispatch.
    change(hub + 0x14, 0x1A000001, 0xEA000001, "bind an empty USB root hub")

    # Preserve the port-change interrupt RMW, at USBINTR on the original TDI.
    for offset, base in ((0x20, 0xB0000000), (0x24, 0xB4000000)):
        change(board + offset, base + 0x18, base + 0x148, "TDI port change interrupt")

    # The host VBUS waits are separate from the OTG event sampler. Preserve
    # the polarity of each predicate, reading BSE and AVV at OTGSC[12,9].
    for offset, old, new in (
        (0x2C, 0xE5932080, 0xE59321A4),
        (0x30, 0xE1A01822, 0xE1A01622),
        (0x44, 0xE5931080, 0xE59311A4),
        (0x48, 0xE1A00821, 0xE1A00621),
        (0x58, 0xE5931080, 0xE59311A4),
        (0x5C, 0xE1A009A1, 0xE1A004A1),
    ):
        change(board + offset, old, new, "TDI VBUS polling")

    # The CX II request/drop pair at +0x80 has no TDI equivalent. Do not
    # redirect writes to OTGSC, which would also acknowledge pending events.
    # These three void leaves only set that pair and log its new value.
    for offset in (0xC8, 0x11C, 0x174):
        change(board + offset, 0xE92D4030, 0xE12FFF1E, "omit CX II request/drop write")
    change(board + 0x6C, 0xE5930080, 0xE3A00000, "no CX II request latch")
    # Skip just the inline RMW. Keep power sequencing and the waits above.
    for offset, load in ((0x24, 0xE3A0020B), (0x88, 0xE3A0032D), (0xA8, 0xE3A0020B)):
        change(bus + offset, load, 0xEA000003, "omit CX II inline request/drop")
