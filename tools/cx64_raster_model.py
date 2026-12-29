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
# PL111 timing captured from stock 4.5.0 on the Napoca and CXCR models.
ROWS = (0x2531004C, 0x110300EF, 0x013F3800, 0)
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


def build(compiler: str, out: Path, reference: bool = False) -> None:
    elf = out / "model.elf"
    objcopy = compiler.removesuffix("gcc") + "objcopy"
    subprocess.run(
        [
            compiler,
            *decoder_args(),
            *(["-DPNCX_REFERENCE"] if reference else []),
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


def run(
    harness: Path, out: Path, order: int, guest: list[int] | None, features: int = 0x185
) -> None:
    if guest is not None:
        (out / "guest.rgb").write_bytes(packed(guest, order))
    extra = ["--load", "0x10610000", "cursor.bin"] if guest is None else []
    columns = features == 0x185
    base = "0x12fb5000" if order == int(columns) else "0x10800000"
    subprocess.run(
        [
            str(harness.resolve()),
            "--model",
            "cx",
            "--features",
            hex(features),
            "--cx-asic",
            "0x10000101" if columns else "0x101",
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
            *extra,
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
    if guest is None:
        if (out / "frame.ppm").read_bytes() != (out / "native.ppm").read_bytes():
            raise RuntimeError("CX scanout differs from original CX II frame")
        print("All 76,800 pixels matched, including the cursor plane.")
        return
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


def capture(harness: Path, snapshot: Path, out: Path, motion: bool) -> None:
    # Only move the touch contact. No simulated clicks or flash saves.
    actions = []
    if motion:
        for i in range(8):
            actions.extend(
                [
                    "--touch-at-us",
                    str(20000 + 21000 * i),
                    str(0.35 + (i % 20) * 0.015),
                    str(0.1 + (i % 30) * 0.02),
                    str(int(i % 20 > 0)),
                    "0",
                ]
            )
        actions.extend(["--max-guest-us", "210000", "--max-instructions", "40000000"])
    else:
        actions.append("--observe-only")
    subprocess.run(
        [
            str(harness.resolve()),
            "--model",
            "cx2",
            "--snapshot-in",
            str(snapshot.resolve()),
            *actions,
            "--lcd-state",
            "lcd.json",
            "--frame",
            "native.ppm",
            "--dump",
            "0xa8000000",
            "153600",
            "guest.rgb",
            "--summary",
            "reference.json",
            "--no-instruction-tail",
            "--trace-limit",
            "0",
            "--io-trace-limit",
            "0",
        ],
        check=True,
        cwd=out,
        timeout=90,
        stdout=subprocess.DEVNULL,
    )
    state = json.loads((out / "lcd.json").read_bytes())
    report = json.loads((out / "reference.json").read_bytes())
    if report["unsupported_accesses"] or report["machine_resets"]:
        raise RuntimeError("unexpected reference hardware state")
    if (state["control"] & 0xFFF) != 0x92D or state["active"] != 0xA8000000:
        raise ValueError("expected the CX II RGB565 display plane")
    c = state["cursor"]
    tile = bytes.fromhex(c["tile"])
    if motion and not c["control"] & 1:
        raise RuntimeError("no visible cursor after touch motion")
    if c["control"] & 1 and (len(tile) != 256 or c["config"] & 1):
        raise ValueError("expected a 32 by 32 cursor")
    prefix = struct.pack("<6I", c["control"], c["config"], c["xy"], c["clip"], *c["palette"])
    (out / "cursor.bin").write_bytes(prefix + tile)
    print("CX II original plane with cursor", "on" if c["control"] & 1 else "off")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("harness", type=Path)
    parser.add_argument("--compiler", default="arm-none-eabi-gcc")
    parser.add_argument("--stock-ppm", type=Path)
    guest_group = parser.add_mutually_exclusive_group()
    guest_group.add_argument("--guest-ppm", type=Path)
    guest_group.add_argument("--cx2-snapshot", type=Path)
    parser.add_argument(
        "--motion", action="store_true", help="simulate cursor movement from a CX II Home snapshot"
    )
    args = parser.parse_args()
    if args.motion and not args.cx2_snapshot:
        parser.error("--motion needs --cx2-snapshot")
    with tempfile.TemporaryDirectory() as d:
        out = Path(d)
        build(args.compiler, out, bool(args.cx2_snapshot))
        stock = frame(args.stock_ppm)
        if args.cx2_snapshot:
            capture(args.harness, args.cx2_snapshot, out, args.motion)
        guest = None if args.cx2_snapshot else frame(args.guest_ppm)
        for features in (5, 0x85, 0x185):
            columns = features == 0x185
            (out / "profile.bin").write_bytes(lcd_profile(COLUMNS if columns else ROWS))
            (out / "stock.rgb").write_bytes(packed(stock, int(columns)))
            for order in (0,) if guest is None else (1, 0, 2):
                run(args.harness, out, order, guest, features)
        if guest is None:
            return
    print(
        "CX A/J/W decoder, three first-frame layouts, VCOMP release, partial updates and cursor passed."
    )


if __name__ == "__main__":
    main()
