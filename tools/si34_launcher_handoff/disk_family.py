"""Pack the supported PNSC images into a shared sector dictionary after PNCZ."""

from __future__ import annotations

import hashlib
import json
import re
import struct
import zlib
from pathlib import Path

from grow_disk import CX_PREFIX, PREFIX, SIZES


def pack(family: Path, payload: Path, out: Path, extra: Path | None = None) -> None:
    if json.loads(family.read_text()).get("guest") == "cx2":
        raise ValueError("CX II non-CAS disks require a paired non-CAS runtime")
    target = out / "payload.pncz.tns"
    if target.resolve() == payload.resolve():
        raise ValueError("Separate build output required")
    _emit(family, target, payload.read_bytes(), extra)


def pack_pages(family: Path, out: Path) -> None:
    """Write only the shared disk dictionary, with no runnable payload."""
    _emit(family, out / "disk.pages", b"", None)


def _emit(family: Path, target: Path, base: bytes, extra: Path | None) -> None:
    out = target.parent
    pages = {bytes(2048): 0, b"\xff" * 2048: 1}
    runs: list[list[int]] = []
    offsets = [0]
    ids = []
    hashes = []
    members = json.loads(family.read_text())["capacities"]
    members.sort(key=lambda x: x["storage"]["sectors"])
    sectors = [x["storage"]["sectors"] for x in members]
    sizes = [8192, 16384, 24576, 32768]
    if sectors != sizes and (extra is not None or sectors != [*sizes, 40960]):
        raise ValueError("Expected 16/32/48/64 MiB disks with an optional 80 MiB disk")
    if extra is not None:
        data = extra.read_bytes()
        if (
            len(data) != 40960 * 2048 + 22528
            or data[32:48] != bytes.fromhex(members[-1]["storage"]["uuid"])[:15] + b"P"
        ):
            raise ValueError("Unexpected 80 MiB geometry")
        members.append(
            {
                "storage": {
                    "uuid": data[32:48].hex(),
                    "sectors": 40960,
                    "initial_container_sha256": hashlib.sha256(data).hexdigest(),
                }
            }
        )
    for member in members:
        s = member["storage"]
        if extra is not None and s["sectors"] == 40960:
            disk = data
        elif "file" in member:
            name = str(member["file"])
            if name != f"{s['sectors'] // 512}.pnsc":
                raise ValueError("Invalid relative volume name")
            disk = (family.parent / name).read_bytes()
        else:
            source = json.loads(Path(member["binding"]["path"]).read_text())["inputs"]["container"]
            disk = Path(source["path"]).read_bytes()
        digest = hashlib.sha256(disk).digest()
        if (
            disk[32:48].hex() != s["uuid"]
            or digest.hex() != s["initial_container_sha256"]
            or len(disk) != 22528 + s["sectors"] * 2048
        ):
            raise ValueError("Invalid initial disk")
        ident = bytes.fromhex(s["uuid"]) + struct.pack("<4I", s["sectors"], len(disk), 1, 0)
        ids.append("{" + ",".join(map(str, ident)) + "}")
        hashes.append("{" + ",".join(map(str, digest)) + "}")
        for pos in range(0, len(disk), 2048):
            page = disk[pos : pos + 2048]
            index = pages.setdefault(page, len(pages))
            if len(runs) > offsets[-1]:
                start, count = runs[-1]
                if index == (start if start < 2 else start + count):
                    runs[-1][1] += 1
                    continue
            runs.append([index, 1])
        offsets.append(len(runs))
    if max(len(runs), len(pages)) > 65535:
        raise ValueError("Sector table overflow")
    with target.open("xb") as stream:
        stream.write(base)
        for block, index in pages.items():
            if index >= 2:
                stream.write(block)
    (out / "disk_family.h").write_text(
        "#pragma once\n#include <stdint.h>\n"
        f"#define PN_BASE_BYTES {len(base)}u\n#define PN_SETUP_BYTES {target.stat().st_size}u\n"
        f"#define PN_DISK_COUNT {len(ids)}u\n"
        "#define PN_DISK_SLOT 0x41eu\n" + _arrays("pn_", ids, hashes, offsets, runs)
    )


def _arrays(
    name: str,
    ids: list[str],
    hashes: list[str],
    offsets: list[int],
    runs: list[list[int]],
    row: str = "struct {uint16_t index,count;}",
) -> str:
    table = ",".join(f"{{{index},{count}}}" for index, count in runs)
    return (
        f"static const uint8_t {name}disk_id[][32]={{" + ",".join(ids) + "};\n"
        f"static const uint8_t {name}disk_hash[][32]={{" + ",".join(hashes) + "};\n"
        f"static const uint16_t {name}first[]={{" + ",".join(map(str, offsets)) + "};\n"
        f"static const {row} {name}runs[]={{" + table + "};\n"
    )


def _verified_table(path: Path, data: bytes, base: int, family: bytes) -> str:
    """Rebuild metadata from numeric fields only. Verify all five complete disks."""
    header = path.with_name("disk_family.h").read_text(encoding="ascii")
    pages = memoryview(data)[base:]
    if (
        f"#define PN_BASE_BYTES {base}u\n" not in header
        or f"#define PN_SETUP_BYTES {len(data)}u\n" not in header
        or "#define PN_DISK_COUNT 5u\n" not in header
        or len(pages) % 2048
    ):
        raise ValueError("Mismatched setup length or disk count")

    def numbers(key: str) -> list[int]:
        match = re.search(rf"\b{re.escape(key)}=([0-9{{}},]+);", header)
        if match is None:
            raise ValueError(f"Missing numeric array {key}")
        return [int(x) for x in re.findall(r"\d+", match[1])]

    ids = bytes(numbers("pn_disk_id[][32]"))
    hashes = bytes(numbers("pn_disk_hash[][32]"))
    offsets = numbers("pn_first[]")
    raw = numbers("pn_runs[]")
    if (
        len(ids) != 160
        or len(hashes) != 160
        or len(offsets) != 6
        or offsets[0] != 0
        or offsets[-1] > 65535
        or offsets[-1] * 2 != len(raw)
    ):
        raise ValueError("Invalid five-size disk table")
    runs = [raw[i : i + 2] for i in range(0, len(raw), 2)]
    for i, mib in enumerate(SIZES):
        sectors = mib * 512
        uid = family + bytes([mib])
        expected = uid + struct.pack("<4I", sectors, (11 + sectors) * 2048, 1, 0)
        if ids[i * 32 : i * 32 + 32] != expected:
            raise ValueError("Mismatched disk edition or geometry")
        digest = hashlib.sha256()
        written = 0
        for index, count in runs[offsets[i] : offsets[i + 1]]:
            if not count or written + count > sectors + 11 or index > 65535:
                raise ValueError("Bad disk sector run")
            if index < 2:
                block = memoryview(bytes([index * 255]) * 2048)
                if not written:
                    raise ValueError("Missing first sector")
                for _ in range(count):
                    digest.update(block)
            else:
                start = (index - 2) * 2048
                block = pages[start : start + count * 2048]
                if len(block) != count * 2048:
                    raise ValueError("Disk sector run outside dictionary")
                if not written and (
                    bytes(block[:8]) != b"PNSTX03\0"
                    or block[20:24] != expected[16:20]
                    or block[32:48] != uid
                ):
                    raise ValueError("Wrong disk header")
                digest.update(block)
            written += count
        if written != sectors + 11 or digest.digest() != hashes[i * 32 : i * 32 + 32]:
            raise ValueError("Initial disk digest mismatch")

    def rows(values: bytes) -> list[str]:
        return ["{" + ",".join(map(str, values[n : n + 32])) + "}" for n in range(0, 160, 32)]

    name = "pn_" if family == PREFIX else "pn_cx_"
    table = _arrays(name, rows(ids), rows(hashes), offsets, runs, "struct pn_sector_run")
    binding = re.search(r"^#define PN_DISK_PATH_OFFSET 0x[0-9a-fA-F]+u$", header, re.MULTILINE)
    if family == PREFIX and binding:
        table += binding[0] + "\n"
    return table


def pack_unified(cm: Path, cx: Path, pages: Path, out: Path) -> None:
    """Join local CM full PNCZ, CX PNL4 and CX disk.pages into one payload.

    cm and pages each use their adjacent generated disk_family.h. The slim
    version is exactly the first PN_BASE_BYTES of the finished file.
    """
    original = cm.read_bytes()
    split = 128 + int.from_bytes(original[12:16], "little")
    stream = original[128:split]
    if (
        original[:8] != b"PNCZ\x01\0\x80\0"
        or original[108:112] != struct.pack("<I", 2)
        or not 146 <= split < 0x700000
        or original[36:40] != struct.pack("<I", zlib.crc32(stream))
        or original[72:104] != hashlib.sha256(stream).digest()
    ):
        raise ValueError("Invalid CM stream")
    encoded = cx.read_bytes()
    if encoded[:8] != struct.pack("<4sI", b"PNL4", 23 << 20):
        raise ValueError("Invalid CX stream")
    end = 8
    for _ in range((23 << 20) // 65536):
        count = int.from_bytes(encoded[end : end + 4], "little")
        end += 4 + count
        if not count or count > 65536 + 65536 // 255 + 16 or end > len(encoded):
            raise ValueError("Invalid CX block")
    if end != len(encoded):
        raise ValueError("Unexpected CX trailer")
    extra = pages.read_bytes()
    cm_tables = _verified_table(cm, original, split, PREFIX)
    cx_tables = _verified_table(pages, extra, 0, CX_PREFIX)
    base = split + len(encoded)
    total = len(original) + len(encoded) + len(extra)
    metadata = (
        "#pragma once\n#include <stdint.h>\n"
        f"#define PN_CM_BYTES {split}u\n#define PN_CX_BYTES {len(encoded)}u\n"
        f"#define PN_BASE_BYTES {base}u\n#define PN_SETUP_BYTES {total}u\n"
        f"#define PN_CM_PAGES {len(original) - split}u\n#define PN_CX_PAGES {len(extra)}u\n"
        "#define PN_DISK_COUNT 5u\n#define PN_DISK_SLOT 0x41eu\n"
        "struct pn_sector_run {uint16_t index,count;};\n" + cm_tables + cx_tables
    )
    out.mkdir(parents=True, exist_ok=True)
    header = out / "disk_family.h"
    if header.exists():
        raise FileExistsError(header)
    with (out / "payload.pncz.tns").open("xb") as output:
        output.write(original[:split])
        output.write(encoded)
        output.write(original[split:])
        output.write(extra)
    with header.open("x", encoding="ascii") as text:
        text.write(metadata)
