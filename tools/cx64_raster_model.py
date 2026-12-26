"""Compile a standalone first-frame guest and check its actual PL111 scanout."""

import argparse
import json
import struct
import subprocess
import tempfile
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DISPLAY = ROOT / "src/boot_display"
CXD = ROOT / "src/cx64_boot"
COLUMNS = (0x2632014C, 0x0402093F, 0x00EF7800, 0)


def lcd_profile(timing: tuple[int, ...]) -> bytes:
    description = bytearray(128)
    struct.pack_into(
        "<10I4H", description, 0, 0x444C4E50, 1, 128, 7, *timing, 0x92D, 0x182, 320, 240, 16, 1
    )
    struct.pack_into("<3Hh", description, 116, 0x11A, 0x1CE, 0x16A, 20)
    struct.pack_into("<I", description, 124, zlib.crc32(description[:124]))
    return bytes(description)


def decoder_args() -> list[str]:
    boot = ROOT / "legacy/CM24/source/boot"
    return [
        "-std=c11",
        "-mcpu=arm926ej-s",
        "-marm",
        "-Os",
        "-ffreestanding",
        "-fno-builtin",
        "-fno-unwind-tables",
        "-fno-asynchronous-unwind-tables",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-nostdlib",
        "-DPN_CX64_LCD",
        "-DPN_DECODE_ANIMATION",
        "-include",
        str(CXD / "pn_cx64_decode.h"),
        "-I" + str(CXD),
        "-I" + str(boot / "include"),
        "-I" + str(DISPLAY),
        "-I" + str(boot / "compressed"),
        "-I" + str(boot / "compressed/freestanding"),
        str(DISPLAY / "pn_decoder_animation.c"),
        str(DISPLAY / "pn_boot_animation.c"),
        str(boot / "compressed/crc32.c"),
        str(boot / "compressed/memory.c"),
    ]


def build(compiler: str, out: Path) -> None:
    elf = out / "model.elf"
    objcopy = compiler.removesuffix("gcc") + "objcopy"
    subprocess.run(
        [
            compiler,
            *decoder_args(),
            "-ffunction-sections",
            "-fdata-sections",
            "-Wl,--gc-sections,--section-start=.entry=0x10000000,-Ttext=0x10001000,--entry=start",
            "-Wl,--defsym=NEW=0x12fb5000,--defsym=RGB=0x10800000",
            str(ROOT / "tools/cx64_raster_model.c"),
            str(DISPLAY / "pn_cx_scanout.c"),
            "-o",
            str(elf),
        ],
        check=True,
    )
    subprocess.run([objcopy, "-O", "binary", str(elf), str(out / "model.bin")], check=True)


def frame(ppm: Path | None) -> list[int]:
    if not ppm:
        return [(i * 5897) & 65535 for i in range(76800)]
    pixels = ppm.read_bytes().removeprefix(b"P6\n320 240\n255\n")
    if len(pixels) != 76800 * 3:
        raise ValueError("expected 320 x 240 RGB PPM from the headless model")
    return [
        ((r >> 3) << 11) | ((g >> 2) << 5) | (b >> 3)
        for r, g, b in struct.iter_unpack("3B", pixels)
    ]


def packed(pixels: list[int], order: int) -> bytes:
    if order:
        rows = range(240) if order == 1 else range(239, -1, -1)
        pixels = [pixels[y * 320 + x] for x in range(320) for y in rows]
    return struct.pack("<76800H", *pixels)


def run(harness: Path, out: Path, order: int, guest: list[int]) -> None:
    (out / "guest.rgb").write_bytes(packed(guest, order))
    base = "0x12fb5000" if order == 1 else "0x10800000"
    subprocess.run(
        [
            str(harness.resolve()),
            "--model",
            "cx",
            "--cx-asic",
            "0x10000101",
            "--payload",
            "model.bin",
            "--load",
            "0x13fb5000",
            "stock.rgb",
            "--load",
            "0xa400fc20",
            "profile.bin",
            "--load",
            base,
            "guest.rgb",
            "--reg",
            "0",
            str(order),
            "--reg",
            "13",
            "0x10600000",
            "--max-instructions",
            "35000000",
            "--max-guest-us",
            "600000",
            "--stop-pc",
            "0x1000f000",
            "--frame",
            "frame.ppm",
            "--summary",
            "run.json",
            "--dump",
            "0x10020000",
            "4",
            "result.bin",
        ],
        cwd=out,
        check=True,
        timeout=90,
    )
    report = json.loads((out / "run.json").read_bytes())
    result = int.from_bytes((out / "result.bin").read_bytes(), "little")
    if (
        result
        or report["pc"] != 0x1000F000
        or report["unsupported_accesses"]
        or report["machine_resets"]
    ):
        raise RuntimeError(f"unexpected ARM result, fixture line {result}, PC {report['pc']:#x}")
    pixels = (out / "frame.ppm").read_bytes().removeprefix(b"P6\n320 240\n255\n")
    if len(pixels) != 320 * 240 * 3:
        raise RuntimeError("invalid rendered frame")
    for y in range(240):
        for x in range(320):
            value = guest[320 * y + x]
            rgb = bytes(
                [
                    (value >> 11) * 255 // 31,
                    ((value >> 5) & 63) * 255 // 63,
                    (value & 31) * 255 // 31,
                ]
            ).hex()
            if y >= 230 and x >= 301:
                rgb = "ffff00"
            if 8 <= y < 13 and x < 9:
                rgb = "ff0000"
            if y == 8 and x < 4:
                rgb = ("00ff00", "ff00ff", "ff0000", "00ffff")[x]
            start = (320 * y + x) * 3
            if pixels[start : start + 3].hex() != rgb:
                raise RuntimeError(f"wrong pixel at {x}, {y}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("harness", type=Path)
    parser.add_argument("--compiler", default="arm-none-eabi-gcc")
    parser.add_argument("--stock-ppm", type=Path)
    parser.add_argument("--guest-ppm", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as d:
        out = Path(d)
        build(args.compiler, out)
        (out / "profile.bin").write_bytes(lcd_profile(COLUMNS))
        (out / "stock.rgb").write_bytes(packed(frame(args.stock_ppm), 1))
        guest = frame(args.guest_ppm)
        for order in (1, 0, 2):
            run(args.harness, out, order, guest)
    print(
        "CX decoder, three first-frame layouts, VCOMP release, partial updates and cursor passed."
    )


if __name__ == "__main__":
    main()
