"""Place the non-CAS 6.4 log partitions between static data and the Ndless image."""

import struct
from pathlib import Path

from cx_guest.boot import BASE, ROOT, SITES, branch
from cx_guest.early import assemble

# These are guest link boundaries, independent of the original OS and unit ID.
BSS_END = 0x10429E34
FIRST_FREE = 0x10429E70
# The CX launch ABI reserves the following 64 KiB page for the start of Ndless.
STAGE_PAGE = 0x11500000
PAGE = 64 * 1024
# The last 8 KiB hold the one-time transition and coarse translation table.
SURFACE_CODE = STAGE_PAGE - 8192
FRONT = SURFACE_CODE - 320 * 320 * 2
POOL_SITE = 0x101B6FE4
RESERVE_SITE = 0x101B7040
FLIP = SURFACE_CODE + 4096


def install_memory(image: bytearray, cx: bool, out: Path) -> None:
    """Keep all five FBS buckets and every large-profile device pool at native size."""
    if not cx:
        # The CAS guest already has compact log partitions and a different link map.
        return

    end = struct.unpack_from("<I", image, BSS_END - BASE)[0]
    heap = struct.unpack_from("<I", image, FIRST_FREE - BASE)[0]
    start = (end + PAGE - 1) & -PAGE
    blocks, remainder = divmod(FRONT - start, 4096)
    code = assemble(
        out,
        ROOT / "src/boot_display/pn_cx_surface.S",
        SURFACE_CODE,
        4096,
        "pn_cx_surface",
        f"pn_log_start={start:#x}",
    ).read_bytes()
    body = slice(SURFACE_CODE - BASE, SURFACE_CODE - BASE + len(code))
    if (
        end != SITES[FIRST_FREE]
        or remainder
        or heap != 0x11700000
        or not 56 <= blocks <= 255
        or any(image[start - BASE : body.start])
        or any(image[body.stop : STAGE_PAGE - BASE])
        or (any(image[body]) and image[body] != code)
    ):
        raise ValueError("no free log partition span before the CX Ndless stage")

    # Move the decoder frame before creating the allocator. Return the log
    # base in r10 and preserve r6 as the end of the five fixed pools.
    edits = (
        (POOL_SITE, 0xE5856000, branch(POOL_SITE, SURFACE_CODE)),
        (RESERVE_SITE, 0xE067C006, branch(RESERVE_SITE, SURFACE_CODE + 0x400)),
        (0x101B6FEC, 0xE286A703, 0xE585A000),  # str r10,[r5] (log base)
        (0x101B7034, 0xE3A03703, 0xE3A03A00 | blocks),  # mov r3,#log size
        # The large profile used to include 768 KiB of logs in both of
        # these offsets. Place WLAN, SDIO and NN consecutively after FBS.
        (0x101B7450, 0xE2867602, 0xE2867705),  # r7 = r6 + 1.25 MiB
        (0x101B7454, 0xE2869707, 0xE2869601),  # r9 = r6 + 1 MiB
        (0x101B7458, 0xE585A010, 0xE5856010),  # WLAN starts at r6
        (0x101B7464, 0xE287A602, 0xE2876602),  # r6 = r7 + 2 MiB
        # All branches now pass the next free address in r6. The native
        # initializer derives FSMEM and the remainder for PSMEM from here.
        (0x101B7000, 0xE08A0008, 0xE0860008),  # add r0,r6,r8
        (0x101B7004, 0xE585A004, 0xE5856004),  # str r6,[r5,#4] (SYSMEM)
    )
    for site, before, after in edits:
        if struct.unpack_from("<I", image, site - BASE)[0] not in (before, after):
            raise ValueError(f"unexpected guest pool initializer at {site:#x}")
    for site, _, after in edits:
        struct.pack_into("<I", image, site - BASE, after)
    image[body] = code
