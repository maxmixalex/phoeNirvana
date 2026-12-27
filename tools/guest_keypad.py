"""Use the 6.4 keypad ABI on first-generation hardware in the Ndless guest."""

import struct

from cx_guest.boot import BASE, branch

# Link map of the existing r2023 post-load hook. Only its address and literal
# pool differ between the two guests. No code runs unless resources are ready.
CAS = (0x117042D4, 0x11704340, 0x11703F30)
NON_CAS = (0x116DBCC8, 0x116DBDA4, 0x116DB8B0)
APP_CALL = 0x115022FC
COMPAT_RETURN = 0x11503238  # sc_install_compat: popeq {r4,pc} after nl_is_cx2()


def install_keypad(image: bytearray, cx: bool) -> None:
    """Extend the app hook without changing hardware detection or any app."""
    start, pool, invoke = NON_CAS if cx else CAS
    offset = pool - start - 8
    old = struct.pack(
        "<11I",
        0xE59F1000 | offset,
        0xE59F3000 | offset,
        0xE0813003,
        0xE1A03123,
        0xE38334EB,
        0xE58232FC,
        0xE59F3000 | (offset - 16),
        0xEE073F3A,
        0xEE073F9A,
        0xEE073F35,
        0xEAFFFFFF,
    )
    old_pool = struct.pack("<3I", invoke, -(APP_CALL + 8) & 0xFFFFFFFF, APP_CALL & ~31)
    # On 6.4 the keypad_type slot is absent. Ndless supplies it and adapts
    # touchpad_read/write's success convention, but normally only on CX II
    # silicon. Drop the early return in this one routine in the RAM copy.
    # Keep the original touchpad selection and all other ASIC checks.
    new_pool = struct.pack("<3I", branch(APP_CALL, invoke, True), COMPAT_RETURN & ~31, 0xE1A00000)
    # Precompute the original app hook BL to make room for a second store.
    # r2 (0x11502000) is live after this block. Publish both cache lines.
    new = struct.pack(
        "<11I",
        0xE59F3000 | offset,  # ldr r3, =BL pnapp_invoke
        0xE58232FC,  # str r3, [r2,#0x2fc]
        0xE59F1000 | (offset - 4),  # ldr r1, =compat line
        0xE59F3000 | (offset - 4),  # ldr r3, =nop
        0xE5813000 | (COMPAT_RETURN & 31),  # str r3, [r1,#0x18]
        0xE2823E2E,  # add r3, r2, #0x2e0
        0xEE071F3A,  # clean D, compat
        0xEE073F3A,  # clean D, app
        0xEE073F9A,  # drain writes
        0xEE071F35,  # invalidate I, compat
        0xEE073F35,  # invalidate I, app
    )
    code = slice(start - BASE, start - BASE + len(old))
    literals = slice(pool - BASE, pool - BASE + len(old_pool))
    current = (bytes(image[code]), bytes(image[literals]))
    if current == (new, new_pool):
        return
    if current != (old, old_pool):
        raise ValueError("unexpected r2023 app hook")
    image[code], image[literals] = new, new_pool
