"""Pack the supported PNSC images into a shared sector dictionary after PNCZ."""

from __future__ import annotations

import hashlib
import json
import struct
from pathlib import Path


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
    table = ",".join(f"{{{index},{count}}}" for index, count in runs)
    (out / "disk_family.h").write_text(
        "#pragma once\n#include <stdint.h>\n"
        f"#define PN_BASE_BYTES {len(base)}u\n#define PN_SETUP_BYTES {target.stat().st_size}u\n"
        f"#define PN_DISK_COUNT {len(ids)}u\n"
        "#define PN_DISK_SLOT 0x41eu\n"
        "static const uint8_t pn_disk_id[][32]={" + ",".join(ids) + "};\n"
        "static const uint8_t pn_disk_hash[][32]={" + ",".join(hashes) + "};\n"
        "static const uint16_t pn_first[]={" + ",".join(map(str, offsets)) + "};\n"
        "static const struct {uint16_t index,count;} pn_runs[]={" + table + "};\n"
    )
