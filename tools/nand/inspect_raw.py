# SPDX-License-Identifier: MIT
"""Read-only physical NAND summary for first-generation CX/CM captures.

Usage: python inspect_raw.py capture.raw [capture.json] [--stock-ram ram]
No data bytes, identities, pathnames or document titles are printed.
A BBM *record* is evidence of a prior assignment, not a restore plan.
"""

import argparse
import json
from collections import Counter
from mmap import ACCESS_READ, mmap
from pathlib import Path
from struct import pack, unpack_from

PAGE = 2112
MAIN = 2048
PPB = 64
PAGES = 65536
BLOCKS = PAGES // PPB
ERASED = b"\xff" * PAGE
BBM_MAGIC = bytes.fromhex("dbc095777a5cf72c")


def _masks(axes: int) -> list[int]:
    # Each pair in the NAND code is the parity of the bits whose addresses
    # have one address bit respectively clear and set.
    ones = (1 << (1 << axes)) - 1
    return [ones // ((1 << (1 << axis)) + 1) << (1 << axis) for axis in range(axes)]


MASKS = {256: _masks(11), 512: _masks(12)}


def ecc(data: bytes) -> bytes:
    value = int.from_bytes(data, "little")
    parity = value.bit_count() & 1
    code = 0xFFFFFF
    for axis, mask in enumerate(MASKS[len(data)]):
        high = (value & mask).bit_count() & 1
        code ^= ((high << 1) | (high ^ parity)) << (axis * 2)
    return (((code >> 6) | (code << 18)) & 0xFFFFFF).to_bytes(3, "little")


def _addresses(image: mmap, block: int, first: int) -> list[int] | None:
    """Read the known dual-copy FlashFX BBM format. Ignore unknown versions."""
    offset = block * PAGE * PPB
    if image[offset : offset + 8] != BBM_MAGIC:
        return None
    count = unpack_from("<H", image, offset + 16)[0]
    reserved = unpack_from("<H", image, offset + 26)[0]
    count &= 0x7FFF
    reserved &= 0x7FFF
    if not (2 <= reserved < MAIN // 4 - 8 and count + reserved + first == BLOCKS):
        return None
    if unpack_from("<H", image, offset + 22)[0] != MAIN:
        return None
    found = []
    for i in range(reserved):
        entry = unpack_from("<I", image, offset + 32 + i * 4)[0]
        if 0x80000000 <= entry < 0x80000000 + count:
            found.append(first + (entry & 0x7FFFFFFF))
    return sorted(found)


def _warnings(path: Path) -> dict[int, int]:
    meta = json.loads(path.read_text(encoding="utf-8"))
    if (meta["pages"], meta["pageBytes"], meta["firstPage"]) != (PAGES, PAGE, 0):
        raise ValueError("report geometry differs from the full capture")
    pages: dict[int, int] = {}
    for item in meta["warnings"]:
        n, status = item["page"], item["status"]
        if (
            type(n) is not int
            or not 0 <= n < PAGES
            or n in pages
            or type(status) is not int
            or status not in (1, 2)
        ):
            raise ValueError("invalid page or warning status")
        pages[n] = status
    return pages


def mounted_pairs(ram: mmap, first: int, bbm_page: bytes) -> list[tuple[int, int]] | None:
    """Match a stock 4.5 lower/BBM object to its copy of this exact NAND page.

    Use only offline post-mount RAM captured from the corresponding model.
    Ignore unrelated copies, nonresident data and unknown layouts.
    """
    origin = 0x10000000
    pos = -1
    while (pos := ram.find(bbm_page, pos + 1)) >= 0:
        pointer = pack("<I", origin + pos)
        ref = -1
        while (ref := ram.find(pointer, ref + 1)) >= 0:
            bbm = ref - 0x34
            if bbm < 0 or bbm + 0x54 > len(ram) or bbm % 4:
                continue
            lower = unpack_from("<I", ram, bbm + 0x3C)[0] - origin
            if lower < 0 or lower + 0x24 > len(ram):
                continue
            if unpack_from("<I", ram, lower + 8)[0] != origin + bbm:
                continue
            blocks, usable, unit = unpack_from("<III", ram, lower + 0x10)
            if blocks + first != BLOCKS or not 0 < usable < blocks or unit != MAIN * PPB:
                continue
            ptr, count = unpack_from("<IH", ram, bbm + 0x14)
            offset = ptr - origin
            if count > blocks - usable or offset < 0 or offset + 4 * count > len(ram):
                continue
            remaps = [unpack_from("<HH", ram, offset + 4 * i) for i in range(count)]
            if all(src < usable <= dst < blocks for src, dst in remaps):
                return sorted((src + first, dst + first) for src, dst in remaps)
    return None


def inspect(
    image: mmap, report: Path | None = None, stock_ram: Path | None = None
) -> dict[str, object]:
    if len(image) != PAGES * PAGE:
        raise ValueError("expected 65,536 physical pages including spare bytes")
    if unpack_from("<I", image, 0x858)[0] != 0x4C9E5F91:
        raise ValueError("expected a first-generation CX/CM manufacturing record")
    start = unpack_from("<I", image, 0x878)[0]
    first, remainder = divmod(start, PPB * MAIN)
    if remainder or not 0 < first < BLOCKS - 2:
        raise ValueError("unexpected filesystem start")
    warnings = _warnings(report) if report else {}
    marks = {p for p in range(PAGES) if image[p * PAGE + MAIN] != 255}
    marked = {n // PPB for n in marks if n % PPB in (0, 1, PPB - 1)}
    all_zero = [b for b in sorted(marked) if not any(image[b * PPB * PAGE : (b + 1) * PPB * PAGE])]
    tables = {}
    counts: Counter[str] = Counter()
    mismatches = set()
    no_codes: list[int] = []
    for p in range(PAGES):
        b = p // PPB
        if b in marked:
            counts["marked_pages_excluded"] += 1
            continue
        data = image[p * PAGE : (p + 1) * PAGE]
        if data == ERASED:
            counts["erased_pages"] += 1
            continue
        spare = data[MAIN:]
        if spare == ERASED[MAIN:]:
            counts["spare_all_ff_pages"] += 1
        if p % PPB == 0 and b >= first:
            addresses = _addresses(image, b, first)
            if addresses is not None:
                tables[b] = addresses
            if data.startswith(b"\xcc\xddDL_FS4.00"):
                counts["flashfx_unit_headers"] += 1
        for sector in range(4):
            base = sector * 512
            section = spare[sector * 16 : sector * 16 + 16]
            flashfx = (section[7] ^ 15).bit_count() <= 1
            offsets = (2, 8) if flashfx else (8,)
            step = 512 // len(offsets)
            for i, off in enumerate(offsets):
                stored = section[off : off + 3]
                computed = ecc(data[base + i * step : base + (i + 1) * step])
                if computed == stored:
                    counts[f"matching_{step}_codes"] += 1
                elif spare == ERASED[MAIN:]:
                    if not no_codes or no_codes[-1] != p:
                        no_codes.append(p)
                else:
                    mismatches.add(p)
    mounted = None
    if stock_ram is not None:
        with stock_ram.open("rb") as file, mmap(file.fileno(), 0, access=ACCESS_READ) as ram:
            for b in tables:
                offset = b * PPB * PAGE
                mounted = mounted_pairs(ram, first, image[offset : offset + MAIN])
                if mounted is not None:
                    break
    return {
        "filesystem_start_block": first,
        "status_warning_counts": dict(Counter(warnings.values())) if report else None,
        "warning_pages_match_marked_pages": set(warnings) == marks if report else None,
        "marked_blocks": sorted(marked),
        "all_zero_marked_blocks": all_zero,
        "marked_pages_outside_marked_blocks": sorted(p for p in marks if p // PPB not in marked),
        "warnings_outside_marked_blocks": sorted(p for p in warnings if p // PPB not in marked),
        "unstable_pages": sorted(p for p, s in warnings.items() if s == 2),
        "mounted_pairs": mounted,
        "bbm_recorded_blocks_by_copy": tables,
        "counts": dict(counts),
        "nonmatching_pages_with_empty_spare": no_codes,
        "nonmatching_pages_with_spare": sorted(mismatches),
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("raw", type=Path)
    parser.add_argument("report", type=Path, nargs="?")
    parser.add_argument("--stock-ram", type=Path, help="optional post-mount CX 4.5 model RAM")
    args = parser.parse_args()
    try:
        with (
            args.raw.open("rb") as file,
            mmap(file.fileno(), 0, access=ACCESS_READ) as image,
        ):
            print(json.dumps(inspect(image, args.report, args.stock_ram), indent=2))
    except (OSError, ValueError, KeyError, TypeError) as exc:
        parser.error(str(exc))
