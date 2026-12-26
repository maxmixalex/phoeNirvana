"""ARM926 small pages for the two private, PIO-only filesystem services."""

import struct

BASE = 0x10000000
PAGE = 4096
SHARED = range(0x11538000, 0x1153C000, PAGE)


def small_page(pa: int, writable: bool, *, private: bool = False, rx: bool = False) -> int:
    """Only private RAM may be write-back. Keep I/O and the switch uncached."""
    flags = 0x552 if writable else 2
    cb = (12 if writable else 8) if private else (8 if rx else 0)
    return pa | flags | cb


def private_pages(image: bytearray, cx: bool) -> dict[int, int]:
    """Normalize source-built and imported modules before PNRT compression.

    Both gateways clean and invalidate on each VIVT address-space switch.
    Never cache aliases, the gateway itself, or any device mapping.
    Return offsets of private pages, indexed by virtual page address.
    """
    table, end = (0x116B0000, 0x116C0000) if cx else (0x1153C000, 0x11543000)
    banks = ((0x11540000, table),) if cx else ((end, 0x116C2000), (0x1170A000, 0x1170F000))
    pages: dict[int, int] = {}
    updates = []
    seen = set()
    for section, entry in enumerate(struct.unpack_from("<4096I", image, table - BASE)):
        if not entry:
            continue
        if entry & 3 == 2 and entry >> 20 == section and section >= 0x800 and not entry & 12:
            continue
        coarse = entry & -1024
        if entry & 3 != 1 or not table + 16384 <= coarse < end:
            raise ValueError("unexpected storage table mapping")
        for i, desc in enumerate(struct.unpack_from("<256I", image, coarse - BASE)):
            if not desc:
                continue
            va = (section << 20) + i * PAGE
            pa = desc & -PAGE
            if pa == va and (pa in SHARED or pa >= 0x80000000) and desc == small_page(pa, True):
                continue
            if (
                (desc & 4095) not in (2, 10, 0x552, 0x55E)
                or pa in seen
                or not any(lo <= pa < hi for lo, hi in banks)
            ):
                raise ValueError("unexpected private storage page or alias")
            pages[va] = pa - BASE
            seen.add(pa)
            updates.append(
                (coarse - BASE + i * 4, small_page(pa, bool(desc & 0x550), private=True))
            )
    for at, value in updates:
        struct.pack_into("<I", image, at, value)
    return pages
