"""Bind the optional Ndless resource to the guest, independently of host ABI."""

import struct

UNAVAILABLE = 6  # pn_ndless_boot.h

# Native CX II versions in r2023 ndless/src/resources/utils.c, in SDK
# dispatch order (ordinary, II-T, CAS). A resource for a different OS is
# not a fallback: upstream's default branch requests a reboot.
R2023 = {
    "5.2.0.771": (34, (0x1040E4D0, 0x1040EAE0, 0x1040F3B0)),
    "5.3.0.564": (39, (0x10416CC0, 0x10417460, 0x10417DA0)),
    "6.2.0.333": (44, (0x10429E10, 0x1042A580, 0x1042AE10)),
    "6.4.0.74": (47, (0x10429EC0, 0x1042A600, 0x1042AEE0)),
}


def r2023_index(os_entry: int) -> int | None:
    """Resolve the exact SDK table row before the staged resource has run."""
    for first, entries in R2023.values():
        if os_entry in entries:
            return first + entries.index(os_entry)
    return None


def edition_name(edition: int) -> str:
    # These are logical PNOS editions. The TI update product numbers differ.
    return {0x1D: "Non-CAS", 0x1E: "CAS", 0x1F: "Exact"}[edition]


def sdk_slot(edition: int) -> int:
    return {0x1D: 0, 0x1F: 1, 0x1E: 2}[edition]


def profile_label(version: str, cas: bool, *, exact: bool = False) -> bytes:
    if cas and exact:
        raise ValueError("conflicting guest editions")
    label = (version + " " + edition_name(0x1F if exact else 0x1E if cas else 0x1D)).encode("ascii")
    if len(label) > 25:
        raise ValueError("guest name exceeds the PNRT profile")
    # Reserve byte 26 in the padding. Older readers require label[27] == 0.
    return label.ljust(26, b"\0") + bytes((int(version not in R2023), 0))


def phase_offset(image: bytes | bytearray, cx: bool) -> int:
    from cx_guest.boot import BASE
    from guest_about import PNUI

    ui = PNUI[cx] - BASE
    tag, phase = struct.unpack_from("<8sI", image, ui)
    # This points to phoeNirvana's pnnd_boot_phase in the Nest module.
    offset = phase - BASE
    if tag != b"PNUI\x02\0\0\0" or offset % 4 or not 0x16D4000 <= offset <= len(image) - 4:
        raise ValueError("missing guest Ndless phase field")
    return int(offset)


def bind_ndless(
    image: bytearray, cx: bool, version: str, cas: bool, *, exact: bool = False
) -> None:
    """Seed PNND_UNAVAILABLE before Nest reads any optional record resource."""
    if cas and exact:
        raise ValueError("conflicting guest editions")
    offset = phase_offset(image, cx)
    if struct.unpack_from("<I", image, offset)[0]:
        raise ValueError("nonzero guest startup phase in the build template")
    if version in R2023:
        if (
            struct.unpack_from("<I", image, 32)[0]
            != R2023[version][1][sdk_slot(0x1F if exact else 0x1E if cas else 0x1D)]
        ):
            raise ValueError("the original guest does not match the r2023 OS entry")
    else:
        # ndless_sync() only runs from PNND_UNCHECKED. No need to edit the
        # user's startup directory, r2023, or the rest of the Nest inbound job.
        struct.pack_into("<I", image, offset, UNAVAILABLE)
