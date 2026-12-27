"""Relink the complete storage gateway, including the common CM mount callback."""

import struct
from pathlib import Path

from build_cx_gate import SHARED, TABLE, compile_gate
from resident_pages import map_poll

COUNTS = 0x1153B5F8


def install_gateway(image: bytearray, output: Path) -> None:
    """Retain only the data bindings from the imported, already paired module."""
    data, symbols = compile_gate(output, animation=True)
    # The close, Nest, resident, and launcher modules were linked separately.
    exports = {
        "pnsi_mount_resources": 0x115381C0,
        "pnsi_register_disk": 0x115381DC,
        "pnsi_resident_transfer": 0x11538910,
        "pnsg_shutdown": 0x11538B48,
        "pnsg_nest_exchange": 0x11538C40,
        "pnsi_sectors": 0x11538F2C,
        "pnsg_config": 0x11538F30,
        "pnsg_window_yield": 0x1153B19C,
        "init": COUNTS,
    }
    if (
        len(data) != 0x4000
        or "pnsg_cm31_ram_enable" not in symbols
        or any(symbols.get(name) != address for name, address in exports.items())
    ):
        raise ValueError("storage gateway link layout changed")
    start = SHARED - 0x10000000
    binding = symbols["pnsi_sectors"] - SHARED
    old = image[start : start + len(data)]
    if len(old) != len(data) or struct.unpack_from("<II", old, binding + 4) != (
        0x33475350,
        0x116B0000,
    ):
        raise ValueError("missing original CX gateway data")
    data[binding : binding + 28] = old[binding : binding + 28]
    image[start : start + len(data)] = data
    map_poll(image, TABLE - 0x10000000, cx=True)
