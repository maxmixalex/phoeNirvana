"""Streamable lossless deduplication of PNOS resource ZIPs.

PNFILES2 keeps PNFILES1 logical offsets, including embedded file aliases.
Only literal bytes are addressed by references. No decompressed history or
scratch file is needed on the handheld. OS and inverse streams are unchanged.
"""

from struct import Struct, pack_into, unpack_from
from zlib import crc32

REF = Struct("<III")
MAX_REFS = 128
MIN_RUN = 1024
MAX_BYTES = 16 << 20


def _start(data: bytes) -> int:
    count, check = unpack_from("<II", data, 8)
    start = 16 + 36 * count
    if (
        not 3 <= count <= 16
        or not start <= len(data) <= MAX_BYTES
        or crc32(data[16:start]) != check
    ):
        raise ValueError("invalid file directory")
    return int(start)


def compact(data: bytes) -> bytes:
    start = _start(data)
    if data[:8] != b"PNFILES1":
        raise ValueError("expected PNFILES1")
    raw = data[start:]
    # Content-defined anchors also work when ZIP headers change length.
    # Keep the first occurrence in the physical literal pool. A match may
    # span adjacent literals, but can never refer to another reference.
    seen: dict[bytes, int] = {}
    pool = bytearray()
    refs = bytearray()
    pos = base = 0
    while len(refs) < MAX_REFS * REF.size:
        pos = raw.find(b"\x00", pos)
        if pos < 0 or pos + 9 > len(raw):
            break
        key = raw[pos + 1 : pos + 9]
        src = seen.setdefault(key, len(pool) + pos - base)
        room = len(pool) + pos - base - src
        if room < MIN_RUN:
            pos += 1
            continue
        # Extend the pool only up to the current anchor. On a hit roll
        # back the duplicate prefix as far as both literal ranges allow.
        pool.extend(raw[base:pos])
        prev = base
        base = pos
        size = 0
        while size < room and pos + size < len(raw) and raw[pos + size] == pool[src + size]:
            size += 1
        if size < MIN_RUN:
            pos += 1
            continue
        back = 0
        while (
            back < min(pos - prev, src, room - size) and raw[pos - back - 1] == pool[src - back - 1]
        ):
            back += 1
        del pool[len(pool) - back :]
        refs.extend(REF.pack(pos - back, src - back, size + back))
        base = pos = pos + size
    if not refs:
        return data
    pool.extend(raw[base:])
    return (
        b"PNFILES2"
        + data[8:start]
        + Struct("<II").pack(len(refs) // REF.size, crc32(refs))
        + refs
        + pool
    )


def expand(data: bytes) -> bytes:
    start = _start(data)
    if data[:8] == b"PNFILES1":
        return data
    if data[:8] != b"PNFILES2" or start + 8 > len(data):
        raise ValueError("unsupported manifest")
    count, check = unpack_from("<II", data, start)
    end = start + 8 + count * REF.size
    refs = data[start + 8 : end]
    if not 1 <= count <= MAX_REFS or end > len(data) or crc32(refs) != check:
        raise ValueError("invalid reference table")
    pool = memoryview(data)[end:]
    out = bytearray()
    cursor = 0
    for at, src, size in REF.iter_unpack(refs):
        stop = cursor + at - len(out)
        if (
            not cursor <= stop <= len(pool)
            or not size
            or src + size > stop
            or start + at + size > MAX_BYTES
        ):
            raise ValueError("invalid literal range")
        out.extend(pool[cursor:stop])
        out.extend(pool[src : src + size])
        cursor = stop
    if start + len(out) + len(pool) - cursor > MAX_BYTES:
        raise ValueError("oversize payload")
    return b"PNFILES1" + data[8:start] + out + pool[cursor:]


def compact_packet(packet: bytes) -> bytes:
    if packet[:8] != b"PNOS0001" or crc32(packet[:124]) != unpack_from("<I", packet, 124)[0]:
        raise ValueError("invalid PNOS header")
    offset, n, _, logical, check = unpack_from("<5I", packet, 20)
    files = packet[offset:]
    if offset < 128 or len(files) != n or crc32(files) != check:
        raise ValueError("invalid PNOS resources")
    unpacked = expand(files)
    packed = compact(unpacked)
    if logical != len(unpacked) or expand(packed) != unpacked:
        raise ValueError("resource size or round-trip mismatch")
    header = bytearray(packet[:128])
    pack_into("<I", header, 24, len(packed))
    pack_into("<I", header, 36, crc32(packed))
    pack_into("<I", header, 124, crc32(header[:124]))
    return bytes(header) + packet[128:offset] + packed
