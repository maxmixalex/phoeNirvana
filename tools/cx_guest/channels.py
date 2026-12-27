"""Bind USB lifecycle messages and first-generation GPIO ownership in 6.4 Non-CAS."""

import struct

from cx_guest.boot import BASE, branch


def bind_channels(image: bytearray, syms: dict[str, int]) -> None:
    # These instructions identify the same callers and result registers as CAS.
    for at, value in (
        (0x100D20B4, 0xE3A00001),
        (0x100CE968, 0xEB000D7C),
        (0x100CC548, 0xEB0008D7),
        (0x100C9EC0, 0xE12FFF34),
        (0x100D20B8, 0xE59F2054),
        (0x100D20BC, 0xE59F3068),
        (0x100DF47C, 0xE3A00001),
        (0x100DF480, branch(0x100DF480, 0x100CF994, True)),
        (0x10AB46EC, 0x10AB4968),
        (0x10BEFF68, 0x10008098),
        (0x10BEFF80, 0x10BEFF8C),
        (0x1061DED8, 0xE3A0001F),
        (0x1061DEDC, branch(0x1061DEDC, 0x10008D3C, True)),
        (0x1061DF8C, 0xE3A00021),
    ):
        if struct.unpack_from("<I", image, at - BASE)[0] != value:
            raise ValueError(f"unexpected 6.4 service at {at:#x}")
    struct.pack_into("<I", image, 0xD20B4, branch(0x100D20B4, syms["pncm_usb_sync_log_level"]))
    # The CX II sets all eight directions after latching GPIO5 bit 1 high.
    # Keep the inherited charger and presence pins, as in CM early_port.
    pc = 0x1042A154
    if struct.unpack_from("<7I", image, pc - BASE - 16) != (
        0xE59F01A8,
        0xE5901000,
        0xE3811002,
        0xE5801000,
        0xE59F019C,
        0xE3A010FD,
        0xE5801000,
    ) or struct.unpack_from("<2I", image, 0x1042A2F4 - BASE) != (
        0x90000154,
        0x90000150,
    ):
        raise ValueError("unexpected early GPIO5 direction setup")
    struct.pack_into("<3I", image, pc - BASE, 0xE5501004, 0xE3C11002, 0xE5401004)
    if image[0xAB4968:0xAB4984].rstrip(b"\0") != b"TI_CN_ERR_STREAM_DISCONNECT":
        raise ValueError("unexpected disconnect message")
    struct.pack_into("<I", image, 0xDF480, branch(0x100DF480, syms["pnnest_cm24_stream_log"], True))
    # CM and CX have the same guest selector map but inherit first-generation
    # charger and presence pins. Block both the public writes and the two
    # direct read/modify/write sequences in the cradle routine.
    if image[0xBEFF8C:0xBEFFAE] != bytes.fromhex(
        "002802040610111213281628191a1a280507281b1c28171828010314141d1f202122"
    ):
        raise ValueError("unexpected GPIO selector table")
    struct.pack_into("<I", image, 0xBEFF68, syms["pncm31_gpio_dispatch"])
    struct.pack_into("<2I", image, 0x61DED8, 0xE3A01000, branch(0x1061DEDC, 0x1061DF8C))
