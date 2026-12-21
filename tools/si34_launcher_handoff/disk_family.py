"""Pack four pinned PNSC images into a shared sector dictionary after PNCZ."""

from __future__ import annotations

import hashlib
import json
import struct
from pathlib import Path


def pack(family: Path, payload: Path, out: Path) -> None:
    base = payload.read_bytes()
    pages = {bytes(2048): 0, b"\xff" * 2048: 1}
    runs: list[list[int]] = []
    offsets = [0]
    ids = []
    hashes = []
    members = json.loads(family.read_text())["capacities"]
    members.sort(key=lambda x: x["storage"]["sectors"])
    if [x["storage"]["sectors"] for x in members] != [8192, 16384, 24576, 32768]:
        raise ValueError("Expected the four supported volumes")
    for member in members:
        s = member["storage"]
        source = json.loads(Path(member["binding"]["path"]).read_text())["inputs"]["container"]
        disk = Path(source["path"]).read_bytes()
        digest = hashlib.sha256(disk).digest()
        if (
            digest.hex() != s["initial_container_sha256"]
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
    target = out / "payload.pncz.tns"
    if target.resolve() == payload.resolve():
        raise ValueError("Separate build output required")
    with target.open("xb") as stream:
        stream.write(base)
        for block, index in pages.items():
            if index >= 2:
                stream.write(block)
    table = ",".join(f"{{{index},{count}}}" for index, count in runs)
    (out / "disk_family.h").write_text(
        "#pragma once\n#include <stdint.h>\n"
        f"#define PN_BASE_BYTES {len(base)}u\n#define PN_SETUP_BYTES {target.stat().st_size}u\n"
        "#define PN_DISK_SLOT 0x41eu\n"
        "static const uint8_t pn_disk_id[4][32]={" + ",".join(ids) + "};\n"
        "static const uint8_t pn_disk_hash[4][32]={" + ",".join(hashes) + "};\n"
        "static const uint16_t pn_first[]={" + ",".join(map(str, offsets)) + "};\n"
        "static const struct {uint16_t index,count;} pn_runs[]={" + table + "};\n"
    )
