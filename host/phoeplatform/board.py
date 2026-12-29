"""Read only public board geometry and OS family information for an offline model.

The product comes from manufacturing data, the LCD generation from the hardware
features, and OS variants from the image headers or the OS word. None relies on
the printed revision, filenames, a unit ID, or the installed Ndless release.
"""

import re
import struct
from dataclasses import asdict, dataclass
from pathlib import Path

# Corresponds to Firebird's flash.cpp, manuf_data_804 and flash_read_settings.
_PRODUCTS = {0x0F: "cx-cas", 0x10: "cx", 0x11: "cm-cas", 0x12: "cm"}
_GUESTS = {name: "cx2-cas" if name.endswith("-cas") else "cx2" for name in _PRODUCTS.values()}
_PACKAGES = {
    "tco": "cx",
    "tcc": "cx-cas",
    "tmo": "cm",
    "tmc": "cm-cas",
    "tco2": "cx2",
    "tcc2": "cx2-cas",
    "tct2": "cx2-t",
}
# Ndless, ndless/src/resources/utils.c, OS detection at 0x10000020.
# This is a build discriminator, not a signature of authenticity.
_OS_WORDS = {
    0x102DBF20: ("cm", "3.1.0.392"),
    0x102DC6B0: ("cm-cas", "3.1.0.392"),
    0x102F0A10: ("cx", "3.1.0.392"),
    0x102F11A0: ("cx-cas", "3.1.0.392"),
    0x10375620: ("cx", "3.6.0.550"),
    0x10376090: ("cx-cas", "3.6.0.550"),
    0x1037C760: ("cx", "3.9.0.463"),
    0x1037CCC0: ("cx-cas", "3.9.0.461"),
    0x1037D160: ("cx", "3.9.1.38"),
    0x1037D6C0: ("cx-cas", "3.9.1.38"),
    0x10386E70: ("cx", "4.0.0.235"),
    0x103873B0: ("cx-cas", "4.0.0.235"),
    0x1038C290: ("cx", "4.0.3.29"),
    0x1038C7D0: ("cx-cas", "4.0.3.29"),
    0x1039C7A0: ("cx", "4.2.0.532"),
    0x1039CD20: ("cx-cas", "4.2.0.532"),
    0x103A3100: ("cx", "4.3.0.702"),
    0x103A3690: ("cx-cas", "4.3.0.702"),
    0x103A9F50: ("cx", "4.4.0.532"),
    0x103AA4E0: ("cx-cas", "4.4.0.532"),
    0x103B1860: ("cx", "4.5.0.1180"),
    0x103B1E60: ("cx-cas", "4.5.0.1180"),
    0x103B27D0: ("cx", "4.5.1.12"),
    0x103B2EF0: ("cx-cas", "4.5.1.12"),
    0x103B3020: ("cx", "4.5.3.14"),
    0x103B3740: ("cx-cas", "4.5.3.14"),
    0x103B3A10: ("cx", "4.5.4.48"),
    0x103B4130: ("cx-cas", "4.5.4.48"),
    0x103B18E0: ("cx", "4.5.5.79"),
    0x103B1F80: ("cx-cas", "4.5.5.79"),
    0x10429E10: ("cx2", "6.2.0.333"),
    0x1042A580: ("cx2-t", "6.2.0.333"),
    0x1042AE10: ("cx2-cas", "6.2.0.333"),
    0x10429EC0: ("cx2", "6.4.0.74"),
    0x1042A600: ("cx2-t", "6.4.0.74"),
    0x1042AEE0: ("cx2-cas", "6.4.0.74"),
}


@dataclass(frozen=True)
class Board:
    model: str
    product: int
    revision: int
    features: int
    hardware: str
    ram_mib: int
    lcd: tuple[int, int, int, int]
    keypad: int
    clocks: int
    sdram: int
    lcd_spi_count: int
    partitions: dict[str, int]
    spare_bytes_per_page: int


@dataclass(frozen=True)
class OS:
    model: str
    version: str
    source: str


def _prefix(source: Path | bytes, size: int) -> bytes:
    if isinstance(source, bytes):
        return source[:size]
    with source.open("rb") as file:
        return file.read(size)


def inspect_board(source: Path | bytes) -> Board:
    """Read PolyDumper's logical manuf pages or the start of raw 2048+64 NAND."""
    data = _prefix(source, 0x848 + 64)
    if not data.startswith(struct.pack("<I", 0x796EB03C)):
        raise ValueError("missing CX/CM manufacturing header")
    offsets = [n for n in (0, 64) if data[0x818 + n : 0x81C + n] == struct.pack("<I", 0x4C9E5F91)]
    if len(offsets) != 1 or len(data) < 0x848 + offsets[0]:
        raise ValueError("missing, ambiguous or truncated CX/CM manufacturing extension")
    spare = offsets[0]
    product, revision = struct.unpack_from("<HH", data, 0x804 + spare)
    if product not in _PRODUCTS:
        raise ValueError(f"unknown manufacturing product {product:#x}")
    features, keypad = struct.unpack_from("<II", data, 0x81C + spare)
    width, height, bpp, color = struct.unpack_from("<4H", data, 0x824 + spare)
    diags, boot2, bootdata, filesys, clocks, sdram, spi = struct.unpack_from(
        "<7I", data, 0x82C + spare
    )
    logsize = (sdram & 7) + ((sdram >> 3) & 7)
    if logsize > 4:
        raise ValueError("invalid SDRAM geometry")
    # These identify families, not a printed revision. An unknown feature
    # word must not silently turn into an A/J/W board in an offline report.
    generation = {0x005: "A", 0x085: "J", 0x185: "W"}.get(features, "unknown")
    return Board(
        _PRODUCTS[product],
        product,
        revision,
        features,
        generation,
        4 << logsize,
        (width, height, bpp, color),
        keypad,
        clocks,
        sdram,
        spi,
        {"diags": diags, "boot2": boot2, "bootdata": bootdata, "filesys": filesys},
        spare,
    )


def identify_word(word: int) -> OS:
    if word not in _OS_WORDS:
        raise ValueError(f"unknown OS word {word:#x}, provide an update header instead")
    return OS(*_OS_WORDS[word], "word")


def identify_raw(source: Path | bytes) -> OS:
    data = _prefix(source, 0x24)
    if len(data) < 0x24:
        raise ValueError("missing OS word at +0x20")
    return identify_word(struct.unpack_from("<I", data, 0x20)[0])


def identify_package(source: Path | bytes) -> OS:
    """Read a CX/CM update header or the first stored CX II manifest in a ZIP."""
    data = _prefix(source, 4096)
    zipped = data.startswith(b"PK\x03\x04")
    if zipped:
        if len(data) < 30:
            raise ValueError("truncated ZIP header")
        method = struct.unpack_from("<H", data, 8)[0]
        size, extra = struct.unpack_from("<HH", data, 26)
        if method != 0 or data[30 : 30 + size] != b"manifest.txt":
            raise ValueError("expected a stored manifest.txt at the start of a CX II update")
        data = data[30 + size + extra :]
    prefix = rb"#\s*" if zipped else b""
    header = re.match(prefix + rb"TI-Nspire\.(\w+)\s+(\d+\.\d{1,2}(?:\.\d+){1,2})(?=\s|$)", data)
    if not header:
        raise ValueError("missing TI-Nspire update header")
    suffix, version = (v.decode("ascii") for v in header.groups())
    if suffix not in _PACKAGES or suffix.endswith("2") != zipped:
        raise ValueError(f"unrecognized update type {suffix}")
    parts = version.split(".")
    if len(parts) == 3:
        parts[1:2] = list(parts[1].zfill(2))
    return OS(_PACKAGES[suffix], ".".join(parts), "update-header")


def route(board: Board, stock: OS | None = None, guest: OS | None = None) -> dict[str, object]:
    """Select an offline model and guest family. This does not build or launch firmware."""
    expected = _GUESTS[board.model]
    for role, image, model in (("stock", stock, board.model), ("guest", guest, expected)):
        if image and image.model != model:
            raise ValueError(
                f"{role} image is for {image.model}, expected {model} on {board.model}"
            )
    return {
        "board": asdict(board),
        "stock": asdict(stock) if stock else None,
        "guest": asdict(guest) if guest else None,
        "guest_model": expected,
        "mode": "offline-identification",
    }


def inspect_report(
    source: Path | bytes, stock: OS | None = None, guest: OS | None = None
) -> dict[str, object]:
    """Inspect the fixed-size public subset written by boardinfo.tns."""
    data = _prefix(source, 193)
    if len(data) != 192 or data[:8] != b"PNBI\1\0\0\0":
        raise ValueError("expected a 192-byte PNBI v1 board.tns")
    raw = bytearray(0x890)
    raw[:4], raw[0x804:0x808], raw[0x818:] = data[56:60], data[60:64], data[64:184]
    board = inspect_board(bytes(raw))
    word, os_id, rev, subtype, lcd, asic = struct.unpack_from("<6I", data, 8)
    if subtype != int(board.model.startswith("cm")):
        raise ValueError("Ndless and manufacturing families disagree")
    if word in _OS_WORDS:
        detected = identify_word(word)
        if stock and (stock.model, stock.version) != (detected.model, detected.version):
            raise ValueError("supplied stock OS does not match the device")
        stock = detected
    result = route(board, stock, guest)
    t0, t1, t2, t3, control, pwm = struct.unpack_from("<6I", data, 32)
    result["device"] = {
        "os_word": hex(word),
        "ndless_os_id": os_id,
        "ndless_revision": rev,
        "asic": hex(asic),
        "lcd_type": lcd,
        "layout": {0: "y*320+x", 2: "x*240+y"}.get(lcd, "unknown"),
        "pl111": [t0, t1, t2, t3, control],
        "brightness": pwm,
        # HW-W can report PPL=320 while the TFT clock counts 240 pixels per line.
        "ppl": (((t0 >> 2) & 63) + 1) * 16,
        "scan": [((t2 >> 16) & 1023) + 1, (t1 & 1023) + 1],
        "lcd_spi": list(struct.iter_unpack("<2I", data[112:176][: 8 * board.lcd_spi_count])),
        "backlight": struct.unpack_from("<3Hh", data, 176),
    }
    return result
