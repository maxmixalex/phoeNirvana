"""Bind the CX active guest window to the bounded first-mount progress callback."""

import struct
import subprocess
from pathlib import Path

HOOK = 0x1153B404
MOUNT = 0x1153B500
SIZE = 256


def build_mount_progress(source: Path, output: Path) -> bytes:
    obj = output / "cx_mount_progress.o"
    raw = obj.with_suffix(".bin")
    subprocess.run(
        ["arm-none-eabi-as", "-mcpu=arm926ej-s", "-o", obj, source], check=True
    )
    subprocess.run(
        ["arm-none-eabi-objcopy", "-O", "binary", "-j", ".text", obj, raw], check=True
    )
    return raw.read_bytes()


def install_mount_progress(image: bytearray, code: bytes) -> None:
    """Apply after assembling the guest overlay and before boot_layers.runtime."""
    site = HOOK - 0x10000000
    offset = MOUNT - 0x10000000
    if (
        len(code) != SIZE
        or len(image) < offset + SIZE
        or struct.unpack_from("<3I", image, site - 4)
        != (0x1AFFFFED, 0xE594001C, 0xEBFFF674)
        or any(image[offset : offset + SIZE])
    ):
        raise ValueError("CX native window or progress slot changed")
    image[offset : offset + SIZE] = code
    struct.pack_into("<I", image, site, 0xEB000000 | ((MOUNT - HOOK - 8) // 4))
