"""Grow a copy of a phoeNirvana disk. Python 3.10+, no dependencies."""

import argparse
from pathlib import Path
from struct import pack_into, unpack, unpack_from
from zlib import crc32

B = 2048
SIZES = (16, 32, 48, 64, 80)
CX_PREFIX = bytes.fromhex("202612100000000000000000000002")
PREFIX = bytes.fromhex("202612100000000000000000000001")


def require(test: bool) -> None:
    if not test:
        raise ValueError("Disk is incomplete, inconsistent or unsupported. Keep the original.")


def word(p: bytearray, i: int) -> int:
    return int(unpack_from("<I", p, i)[0])


def put(p: bytearray, i: int, v: int) -> None:
    pack_into("<I", p, i, v & 0xFFFFFFFF)


def check(p: bytearray, at: int, verify: bool = False) -> None:
    stored = word(p, at)
    put(p, at, 0)
    value = (
        crc32(p)
        if at in (52, 64)
        else (word(p, 64 if at == 108 else 0) + sum(unpack("<512I", p))) & 0xFFFFFFFF
    )
    if verify:
        require(stored == value)
    put(p, at, value)


def grow(data: bytearray, mib: int) -> bytearray:
    """Retain both generations and never edit the input buffer."""
    require(len(data) >= 12 * B)
    n = word(data, 20)
    m = mib * 512
    if mib not in SIZES or n >= m:
        raise ValueError("Choose a larger size up to 80 MiB.")
    require(n in [s * 512 for s in SIZES] and len(data) == (n + 11) * B)
    out = data + bytearray((m - n) * B)

    def get(i: int) -> bytearray:
        return out[i * B : (i + 1) * B]

    def save(i: int, page: bytearray) -> None:
        out[i * B : (i + 1) * B] = page

    header = get(0)
    family = bytes(header[32:47])
    require(family in (PREFIX, CX_PREFIX))
    before = family + bytes([n // 512])
    after = family + bytes([mib])
    require(header[:8] == b"PNSTX03\x00" and header[32:48] == before and word(header, 8) == 3)
    check(header, 52, True)
    header[32:48] = after
    put(header, 20, m)
    check(header, 52)
    save(0, header)
    master = get(11)
    require(
        master[64:68] == b"MAST"
        and word(master, 68) == 0x010D047E
        and word(master, 72) == B
        and word(master, 76) == n
    )
    check(master, 108, True)
    old = n // 8192 + 1
    new = m // 8192 + 1
    first = word(master, 80) - old
    end = word(master, 84)
    require(first > 0 and end == first + 2 * old + 1 and end < n and word(master, 96) == old)
    for k in range(2):
        start = first + k * (old + 1)
        dest = n + k * (new + 1)
        meta = get(11 + start + old)
        check(meta, 60, True)
        require(
            meta[:4] == b"META"
            and word(meta, 16) == first
            and word(meta, 20) == first + old + 1
            and word(meta, 24) + word(meta, 28) == n
            and word(meta, 8) < n
            and word(meta, 12) < n
        )
        maps = [get(11 + start + i) for i in range(old)]
        require(
            all(
                p[:4] == b"IMAP" and ((word(meta, 64) >> (2 * i)) & 3) < 2
                for i, p in enumerate(maps)
            )
        )
        maps.extend(bytearray(b"IMAP") + bytearray(B - 4) for _ in range(new - old))
        for a, z, state in [(first, end + 1, 0), (n, n + 2 * (new + 1), 2)]:
            for lba in range(a, z):
                page = maps[lba // 8160]
                ix = 8 + lba % 8160 // 4
                shift = 2 * (lba % 4)
                page[ix] = (page[ix] & ~(3 << shift)) | (state << shift)
        put(meta, 16, n)
        put(meta, 20, n + new + 1)
        used = word(meta, 28) + 2 * (new - old)
        put(meta, 24, m - used)
        put(meta, 28, used)
        check(meta, 60)
        for j, p in enumerate([*maps, meta]):
            save(11 + dest + j, p)
        put(master, 80 + 4 * k, dest + new)
    put(master, 76, m)
    put(master, 96, new)
    check(master, 108)
    save(11, master)
    generations = [word(get(i), 16) for i in (1, 6)]
    require(abs(generations[0] - generations[1]) == 1)
    for k, i in enumerate((1, 6)):
        rec = get(i)
        check(rec, 64, True)
        require(
            rec[:8] == b"PNSTJR03"
            and word(rec, 8) == 1
            and word(rec, 20) == 1
            and generations[k] % 2 == k
            and rec[48:64] == before
        )
        at, count = word(rec, 32), word(rec, 36)
        require(1 <= count <= 4 and at + count <= n and word(rec, 40) == count * B)
        payload = out[(i + 1) * B : (i + 1 + count) * B]
        require(crc32(payload) == word(rec, 44))
        if generations[k] == max(generations):
            require(payload == data[(11 + at) * B : (11 + at + count) * B])
        if not at:
            payload[:B] = master
            save(i + 1, master)
            put(rec, 44, crc32(payload))
        rec[48:64] = after
        check(rec, 64)
        save(i, rec)
    return out


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("mib", type=int, choices=SIZES[1:])
    parser.add_argument("output", type=Path, nargs="?", default=Path("disk.pnsc.tns"))
    args = parser.parse_args()
    try:
        require(args.source.stat().st_size in [s * 1048576 + 11 * B for s in SIZES[:-1]])
        buf = grow(bytearray(args.source.read_bytes()), args.mib)
        with args.output.open("xb") as f:
            if f.write(buf) != len(buf):
                raise OSError("Short write")
        print(f"Created {args.output} ({args.mib} MiB). Keep {args.source} as backup.")
    except (ValueError, OSError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
