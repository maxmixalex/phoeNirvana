"""Lossless OS storage and the two input streams consumed by the SRAM loader."""

import hashlib
import json
import lzma
import struct
import zlib
from functools import lru_cache
from pathlib import Path

from host_runtime_payload import FILTER, HEADER

CM, CX = 0x1E064074, 0x1D064074
BASE = 0x10000000
FILTERS = [{"id": lzma.FILTER_ARM}, FILTER]
BLOCK = struct.Struct("<III")


def compress(data: bytes) -> bytes:
    return lzma.compress(data, format=lzma.FORMAT_RAW, filters=FILTERS)


def digest(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def record(off: int, body: bytes) -> bytes:
    return struct.pack("<II", off, len(body)) + body


def apply(image: bytearray, records: bytes) -> None:
    pos = 0
    while pos < len(records):
        off, length = struct.unpack_from("<II", records, pos)
        pos += 8
        if not 0 < length <= len(records) - pos or off + length > len(image):
            raise ValueError("invalid literal extent")
        image[off : off + length] = records[pos : pos + length]
        pos += length


def stream(raw: bytes, records: bytes) -> bytes:
    packed = compress(raw)
    return BLOCK.pack(len(raw), len(packed), len(records)) + packed + records


def expand(data: bytes, result: bytearray) -> int:
    raw, packed, direct = BLOCK.unpack_from(data)
    end = BLOCK.size + packed
    part = lzma.decompress(data[BLOCK.size : end], format=lzma.FORMAT_RAW, filters=FILTERS)
    if len(part) != raw or end + direct > len(data):
        raise ValueError("invalid segment")
    result.extend(part)
    apply(result, data[end : end + direct])
    return int(end + direct)


def encode_os(path: Path, cx: bool) -> tuple[bytes, bytes, bytes]:
    """Store the lossless inverse of the CM glyph layout out of the boot path."""
    original = (path / ("cx.bin" if cx else "cas-clean.bin")).read_bytes()
    raw = bytearray(original)
    direct = bytearray()
    restore = bytearray()
    if not cx:
        glyphs = (path / "fonts.bin").read_bytes()
        for off, length, start in json.loads((path / "fonts.json").read_bytes()):
            restore.extend(record(off, original[off : off + length]))
            raw[off : off + length] = bytes(length)
            if start >= 0:
                direct.extend(record(off, glyphs[start : start + length]))
    body = stream(bytes(raw), bytes(direct))
    inverse = compress(bytes(restore)) if restore else b""
    if recover(body, inverse) != original:
        raise ValueError("lossy OS representation")
    return body, inverse, digest(original)


def recover(body: bytes, inverse: bytes) -> bytes:
    clean = bytearray()
    if expand(body, clean) != len(body):
        raise ValueError("unexpected OS trailer")
    if inverse:
        apply(clean, lzma.decompress(inverse, format=lzma.FORMAT_RAW, filters=FILTERS))
    return bytes(clean)


def edits(source: bytes, target: bytes, *, base: int = 0) -> bytes:
    """Coalesce nearby changes without storing whole pages of guest code."""
    records = bytearray()
    start = end = 0
    if len(source) != len(target):
        raise ValueError("guest edit length mismatch")
    for offset in range(0, len(source), 4096):
        src = source[offset : offset + 4096]
        dst = target[offset : offset + 4096]
        if src == dst:
            continue
        for i, (old, new) in enumerate(zip(src, dst, strict=True), offset):
            if old == new:
                continue
            if i - end > 8 and start != end:
                records.extend(record(base + start, target[start:end]))
                start = end
            if start == end:
                start = i
            end = i + 1
    if start != end:
        records.extend(record(base + start, target[start:end]))
    return bytes(records)


class SharedLayers:
    """Use one compressed code block per memory range, plus literal differences."""

    def __init__(self) -> None:
        self.blocks: dict[tuple[int, int], tuple[bytes, bytes]] = {}

    def encode(self, start: int, raw: bytes) -> tuple[bytes, bytes]:
        key = (start, len(raw))
        if key not in self.blocks:
            self.blocks[key] = raw, compress(raw)
        template, packed = self.blocks[key]
        return packed, edits(template, raw, base=start)


@lru_cache(maxsize=2)
def _resident_stream(image: bytes) -> bytes:
    return stream(image, b"")


def runtime(
    body: bytes,
    image: bytes,
    cx: bool,
    *,
    inverse: bytes = b"",
    shared: SharedLayers | None = None,
) -> tuple[bytes, bytes]:
    result = bytearray()
    expand(body, result)
    # Use the lossless font records already present in PNOS on the large
    # memory layout. CM consumes the compact layout directly.
    restored = 0
    if inverse:
        records = lzma.decompress(inverse, format=lzma.FORMAT_RAW, filters=FILTERS)
        restored = len(records)
        if not cx or not 0 < restored <= 8 << 20:
            raise ValueError("font restore exceeds CX scratch")
        apply(result, records)
    changes = edits(bytes(result), image[: len(result)])
    # The resident is a distinct stream. Decode directly into its final
    # range between the guest extension and the remaining guest services.
    lo, hi = (0x1540000, 0x1540000 + 1537024) if cx else (0x1543000, 0x16C2000)
    # Align the first code block independently of the length of the native
    # image. The gap is zero-initialized by SRAM, never read from NAND.
    first = 0x14FE000 if cx else 0x14F9000
    gap = first - len(result)
    if gap < 0 or any(image[len(result) : first]):
        raise ValueError("guest extension overlaps stock image or nonzero data")
    result.extend(bytes(gap))
    blocks = shared or SharedLayers()
    p, delta = blocks.encode(first, image[first:lo])
    s, tail_edits = blocks.encode(hi, image[hi:])
    changes += delta + tail_edits
    prefix = BLOCK.pack(lo - first, len(p), 0) + p
    host = _resident_stream(image[lo:hi])
    suffix = BLOCK.pack(len(image) - hi, len(s), len(changes)) + s + changes
    tail = prefix + host + suffix
    for section in (prefix, host, suffix):
        if expand(section, result) != len(section):
            raise ValueError("unexpected overlay trailer")
    if result != image:
        raise ValueError("runtime output mismatch")
    ram = (64 if cx else 32) << 20
    payload = body + inverse + tail
    fields = (
        b"PNCZ",
        1,
        128,
        4,
        len(payload),
        len(image),
        BASE,
        gap,
        8 << 20,
        zlib.crc32(image),
        zlib.crc32(payload),
        digest(image),
        digest(payload),
        0,
        1 if cx else 2,
        BASE + ram,
        BASE,
        ram,
        restored,
    )
    header = bytearray(HEADER.pack(*fields))
    struct.pack_into("<I", header, 104, zlib.crc32(header))
    if not cx and len(payload) + 128 >= 7 << 20:
        raise ValueError(f"CM staging overflow ({len(payload) + 128} B, overlay {len(changes)} B)")
    return bytes(header), tail
