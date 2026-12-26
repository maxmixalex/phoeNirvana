"""One private FlashFX VBF map layout shared by CM 3.1 and CX 4.5."""

import struct

# CM uses this count already. On CX the same 21 additional slots consume
# 179,760 bytes plus lock overhead in the unchanged 748 KiB private heap.
REGION_SLOTS = 24
CX_CREATE = 0x1044CB4C


def region_words(ctor: int, slots: int = REGION_SLOTS) -> tuple[tuple[int, int, int], ...]:
    """Return (site, original, replacement) for this ARM cache constructor family."""
    # The VBF owner allocates and clears its maps using one shared literal.
    # All cache-wide bounds, token counts and lock lifetimes must agree.
    n = slots
    return (
        (ctor + 0x058, 0xE3A03002, 0xE3A03000 | (n - 1)),  # recreate
        (ctor + 0x168, 0xE3A01003, 0xE3A01000 | n),  # tokens
        (ctor + 0x23C, 0xE3530002, 0xE3530000 | (n - 1)),  # create locks
        (ctor + 0x250, 0xE3530003, 0xE3530000 | n),  # lock count
        (ctor + 0x2E4, 0x65DC, 0x18C + n * 0x2170),  # allocation
        (ctor + 0x3B4, 0xE3530002, 0xE3530000 | (n - 1)),  # invalidate
        (ctor + 0x41C, 0xE3A03002, 0xE3A03000 | (n - 1)),  # destroy locks
        (ctor + 0x868, 0xE3530002, 0xE3530000 | (n - 1)),  # lookup
        (ctor + 0x8CC, 0xE3530002, 0xE3530000 | (n - 1)),  # replacement wrap
    )


def install_regions(image: bytearray, pages: dict[int, int], cx: bool) -> None:
    """One policy for both constructors, including already-tuned modules."""
    ctor = CX_CREATE if cx else 0x1037457C
    changes = [(pages[pc & -4096] + (pc & 4095), old, new) for pc, old, new in region_words(ctor)]
    current = [struct.unpack_from("<I", image, at)[0] for at, _, _ in changes]
    if current == [new for _, _, new in changes]:
        return
    if (
        current != [old for _, old, _ in changes]
        or struct.unpack_from("<I", image, changes[4][0] - 4)[0] != 0x2170
    ):
        raise ValueError("unexpected VBF cache layout")
    for site, _, new in changes:
        struct.pack_into("<I", image, site, new)
