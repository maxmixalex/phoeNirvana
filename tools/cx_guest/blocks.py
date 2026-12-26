"""Pack a guest into independent 64 KiB blocks for the shared boot file."""

import ctypes
import ctypes.util
import struct
from pathlib import Path

BLOCK = 65536


def pack(guest: Path, target: Path) -> None:
    name = ctypes.util.find_library("lz4")
    if not name:
        raise RuntimeError("install liblz4 to build the private boot file")
    encode = ctypes.CDLL(name).LZ4_compress_default
    encode.argtypes = [ctypes.c_char_p, ctypes.c_void_p, ctypes.c_int, ctypes.c_int]
    encode.restype = ctypes.c_int
    buf = ctypes.create_string_buffer(BLOCK + BLOCK // 255 + 16)
    size = guest.stat().st_size
    if size != 23 << 20:
        raise ValueError("incorrect guest length")
    with guest.open("rb") as f, target.open("wb") as out:
        out.write(struct.pack("<4sI", b"PNL4", size))
        for _ in range(size // BLOCK):
            data = f.read(BLOCK)
            n = encode(data, buf, len(data), len(buf))
            if not n or len(data) != BLOCK:
                raise ValueError("incomplete guest block")
            out.write(struct.pack("<I", n))
            out.write(buf.raw[:n])
