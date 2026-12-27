"""Guest 6.4.0.74 synchronization fixes common to first-generation colour boards."""

import struct
from collections.abc import Callable

Patch = Callable[[int, bytes, bytes, str], None]


def patch_kpc_touch(patch: Patch) -> None:
    # GPIO11 is active low. CM 3.1 (101bcdb8) and CX 4.5 (10240a3c)
    # both read the input register. The direction register stays high.
    patch(
        0x1001F4FC,
        struct.pack("<I", 0xE5910030),
        struct.pack("<I", 0xE5910038),
        "touch: read GPIO input before enabling interrupts",
    )
    # Drain once through the guest sensor read. The IRQ worker can recursively
    # reconfigure on invalid status. Each edition retains its context literal.
    patch(
        0x1001F560,
        bytes.fromhex("80509fe5fc10a0e368209fe50130a0e3"),
        struct.pack("<4I", 0xE59F0068, 0xE3A01000, 0xEBFF8ECF, 0xEA000004),
        "touch: drain a held report without dispatching a gesture",
    )


def patch_notification(patch: Patch, noncas: bool) -> None:
    # A synchronous sender that did not acquire NOTE_LST must release
    # only NOTE_CNT, even when the owner has already dropped depth to zero.
    patch(
        0x100FB430 if noncas else 0x100FB65C,
        struct.pack("<I", 0x15953084),
        struct.pack("<I", 0x1A000003),
        "notification: release the list only from the owning task",
    )
