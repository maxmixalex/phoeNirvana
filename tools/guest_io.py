"""Bind PL022 and the physical ON input in both first-generation guest layouts."""

import struct
import subprocess
from pathlib import Path
from zlib import crc32

from cx_guest.boot import BASE, branch
from cx_guest.early import SOURCE, assemble

OPEN, CLOSE, ON = 0x10019C04, 0x10019C28, 0x10001F40
SSP = (0x11535874, 0x1153F350)


def install_io(image: bytearray, cx: bool, out: Path) -> None:
    # The immutable CM and CX pages have different entry spacing. Preserve
    # both native call targets, even for direct calls in the resident page.
    start = SSP[cx]
    delta = 0x40 if cx else 0x48
    for site, entry in ((OPEN, start), (CLOSE, start + delta)):
        if struct.unpack_from("<I", image, site - BASE)[0] != branch(site, entry):
            raise ValueError("unexpected PL022 gate binding")
    obj = out / "firstgen-ssp.o"
    code = out / "firstgen-ssp.bin"
    subprocess.run(
        [
            "arm-none-eabi-gcc",
            "-mcpu=arm926ej-s",
            "-marm",
            "-c",
            *([] if cx else ["-DPN_SSP_SPLIT"]),
            SOURCE / "pn_cx_ssp.S",
            "-o",
            obj,
        ],
        check=True,
    )
    subprocess.run(["arm-none-eabi-objcopy", "-j.text", "-O", "binary", obj, code], check=True)
    clock = assemble(out, SOURCE / "pn_cx_gate_clock.S", 0x116C3200, 0x100, "pn_cx_clock_query")
    # The independent ON leaf includes its literal. Execute it in place
    # on both guests instead of detouring through the CX clock dispatcher.
    for address, body, size, expected in (
        (start, code.read_bytes(), delta + 72, 0xA7BAE1B4 if cx else 0xD122ADC3),
        (ON, clock.read_bytes()[0x90:], 24, 0xD1A1423F if cx else 0xC2ADA1D8),
    ):
        slot = slice(address - BASE, address - BASE + size)
        if len(body) != size or (image[slot] != body and crc32(image[slot]) != expected):
            raise ValueError(f"unexpected gate at {address:#x}")
        image[slot] = body
