"""Place the non-CAS 6.4 log partitions between static data and the Ndless image."""

import struct

from cx_guest.boot import BASE, SITES

# These are guest link boundaries, independent of the original OS and unit ID.
BSS_END = 0x10429E34
FIRST_FREE = 0x10429E70
# The CX launch ABI reserves the following 64 KiB page for the start of Ndless.
STAGE_PAGE = 0x11500000
PAGE = 64 * 1024


def install_memory(image: bytearray, cx: bool) -> None:
    """Keep all five FBS buckets and every large-profile device pool at native size."""
    if not cx:
        # The CAS guest already has compact log partitions and a different link map.
        return

    end = struct.unpack_from("<I", image, BSS_END - BASE)[0]
    heap = struct.unpack_from("<I", image, FIRST_FREE - BASE)[0]
    start = (end + PAGE - 1) & -PAGE
    pages, remainder = divmod(heap - start, PAGE)
    log_pages = (STAGE_PAGE - start) // PAGE
    if (
        end != SITES[FIRST_FREE]
        or remainder
        or not 0 < pages <= 255
        or not 7 <= log_pages <= 255
        or any(image[start - BASE : STAGE_PAGE - BASE])
    ):
        raise ValueError("no free log partition span before the CX Ndless stage")

    # r0 is the runtime heap floor. The original routine calculates r6 as
    # the end of the five fixed pools. Keep that calculation intact. Save
    # LogPart's independent base in the normal table, using callee-saved
    # r10 across the native profile lookup. Immediates with rotation 8
    # encode the page count in bits 16..23. No new guest instructions.
    edits = (
        (0x101B6FE4, 0xE5856000, 0xE240A800 | pages),  # sub r10,r0,#offset
        (0x101B6FEC, 0xE286A703, 0xE585A000),  # str r10,[r5] (log base)
        (0x101B7034, 0xE3A03703, 0xE3A03800 | log_pages),  # mov r3,#log size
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
