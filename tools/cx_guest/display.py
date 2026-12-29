"""Bind the guest display providers to a live first-generation CX scanout."""

import struct
import subprocess
from collections.abc import Callable
from pathlib import Path

from guest_ndless import r2023_index

from cx_guest.board_io import CLOSE, OPEN
from cx_guest.boot import BASE, BUILD, ROOT, branch
from cx_guest.splash import ANIMATION_END, build_splash, lookup
from cx_guest.splash import BASE as SPLASH

LDF_COPY = 0x1002EB84
DISPLAY = 0x1153D000
LIMIT = 0x1153EB00
# The guest's read-only LOGO device uses its own embedded LDF resources.
# As on CM, select it alongside the panel, using the real display probe.
# Keep the original
# display supervisor, row buffer, VCOMP interrupt and completion callback.
LDF = 0x10BF0354
PROBES = (0x10BF0170, 0x10BEFD68, 0x10BEFFB8, LDF + 8)
CONTROL = 0x10BF01D8
CURSOR = 0x10BF0020
VCOMP_TRANSFER = 0x10006BD4
NDLESS_PROBE = 0x116DBD98


def display(work: Path, out: Path) -> list[str]:
    """Build the ARM display adapter and return model RAM bindings."""
    with (work / "entry.bin").open("rb") as f:
        for address, expected in (
            *((probe, 0x1007546C) for probe in PROBES),
            (LDF + 0x64, 30),
            (LDF + 0x70, 0x10011160),
            (CONTROL, 0x10010348),
            (CURSOR, 0x10009D1C),
            (VCOMP_TRANSFER, branch(VCOMP_TRANSFER, 0x100401B8, True)),
        ):
            f.seek(address - BASE)
            if f.read(4) != struct.pack("<I", expected):
                raise ValueError(f"unexpected 6.4 display provider at {address:#x}")

    binary = compile_display(out, plate=False)
    args = ["--load", hex(DISPLAY), str(binary)]
    for site in PROBES:
        args.extend(("--set32", hex(site), hex(DISPLAY)))
    args.extend(("--set32", hex(CONTROL), hex(DISPLAY + 0x100)))
    args.extend(("--set32", hex(CURSOR), hex(DISPLAY + 0x400)))
    args.extend(
        (
            "--set32",
            hex(VCOMP_TRANSFER),
            hex(branch(VCOMP_TRANSFER, DISPLAY + 0x300, True)),
        )
    )
    return args


def _identity(pc: int) -> int:
    return pc


def compile_display(
    out: Path, *, plate: bool, move: Callable[[int], int] = _identity, slot: int | None = None
) -> Path:
    # Reference addresses are symbol IDs. Resolve all native imports before
    # linking, including constants that GCC could fold into instructions.
    shift = move(0x114CC000) - 0x114CC000
    imports = {
        "pn_surface_shift": shift,
        "pn_display_cursor": move(0x10009D1C),
        "pn_display_task": move(0x11362B48) - 4,
        "pn_display_panel": move(0x11363000) + 0x3D0,
        "pn_display_timer": move(0x10006DE4),
        "pn_display_request": move(0x10006DB8),
        "pn_display_copy": move(0x10424BE8),
        "pn_display_spi": move(0x10010838),
        "pn_ssp_open": move(OPEN),
        "pn_ssp_close": move(CLOSE),
    }
    source = ROOT / "src/boot_display"
    elf = out.resolve() / "pn_cx_guest_display.elf"
    binary = elf.with_suffix(".bin")
    subprocess.run(
        [
            *BUILD,
            f"-DPN_CX_SURFACE_SHIFT={shift:#x}",
            *([f"-DPNND_LCD_SLOT={slot}"] if slot is not None else []),
            *(f"-Wl,--defsym={key}={value:#x}" for key, value in imports.items()),
            *(
                [
                    "-DPN_CX_BOOT_PLATE",
                    "-Wl,--undefined=pn_cx_ldf",
                    "-Wl,--undefined=pn_cx_display_timer",
                    f"-Wl,--defsym=pnna_tick={SPLASH + 4:#x}",
                ]
                if plate
                else []
            ),
            "-DPN_CX_DISPLAY_OWNER",
            "-ffunction-sections",
            "-fdata-sections",
            "-Ilegacy/CM24/source/boot/include",
            f"-Wl,--gc-sections,-T,{source / 'pn_cx_guest_display.ld'}",
            source / "pn_cx_guest_display.c",
            source / "pn_cx_scanout.c",
            source / "pn_cx_present.S",
            "-o",
            elf,
        ],
        check=True,
        cwd=ROOT,
    )
    subprocess.run(["arm-none-eabi-objcopy", "-O", "binary", elf, binary], check=True)
    if not 0 < binary.stat().st_size <= LIMIT - DISPLAY:
        raise ValueError("display provider exceeds reserved memory")
    return binary


def install_display(image: bytearray, out: Path, font: Path) -> None:
    """Build the display and animation with the same glyphs as the boot manager."""
    for address, expected in (
        (0x10006D38, 0xE3A0C00A),  # DISPCPY initial and repeat interval
        (0x10006D78, 0x10006DE4),
        (0x10006DE4, 0xEAFFFFF3),
        (SPLASH, 0xE92D47F0),
        (NDLESS_PROBE, DISPLAY),
        (0x116DBC94, 0xE12FFF33),
        (SPLASH + 0x26C, 0x116E8A80),
        (LDF_COPY - 8, 0xE5941004),
        (LDF_COPY - 4, 0xE3A02B96),
        (LDF_COPY, branch(LDF_COPY, 0x10424BE8, True)),
        (LDF_COPY + 4, 0xE5940004),
        (VCOMP_TRANSFER, branch(VCOMP_TRANSFER, DISPLAY + 0x300, True)),
        (0x10006D08, 0x11362B44),
        (CONTROL, DISPLAY + 0x100),
        (CURSOR, DISPLAY + 0x400),
    ):
        if struct.unpack_from("<I", image, address - BASE)[0] != expected:
            raise ValueError(f"unexpected paired display binding at {address:#x}")
    # Replace the original entry with a direct jump to the animation.
    # The diagnostic linker may subsequently route it through its observer.
    struct.pack_into("<I", image, SPLASH - BASE, branch(SPLASH, SPLASH + 4))
    link_display(image, out, font=font)


def link_display(
    image: bytearray, out: Path, move: Callable[[int], int] = _identity, *, font: Path
) -> None:
    """Link the display object and connect its entries to the selected guest."""
    shift = move(0x114CC000) - 0x114CC000
    splash = build_splash(out, font, 0x116E8A80, shift=shift).read_bytes()
    # Keep the first branch. The template linker binds this word to the
    # retained-event observer, outside the animation object.
    image[SPLASH - BASE + 4 : ANIMATION_END - BASE] = splash[4:].ljust(
        ANIMATION_END - SPLASH - 4, b"\0"
    )
    slot = r2023_index(struct.unpack_from("<I", image, 32)[0])
    binary = compile_display(out, plate=True, move=move, slot=slot)
    symbols = lookup(binary.with_suffix(".elf"))
    handler = symbols["pn_cx_ldf"]
    struct.pack_into("<I", image, move(0x10006D38) - BASE, 0xE3A0C005)
    struct.pack_into("<I", image, move(0x10006D78) - BASE, symbols["pn_cx_display_timer"])
    struct.pack_into("<I", image, NDLESS_PROBE - BASE, symbols["pn_cx_lcd_bind"])
    image[DISPLAY - BASE : LIMIT - BASE] = binary.read_bytes().ljust(LIMIT - DISPLAY, b"\0")
    site = move(LDF_COPY)
    struct.pack_into("<I", image, site - BASE, branch(site, handler, True))
