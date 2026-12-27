"""Read a mounted first-generation stock RAM dump starting at 0x10000000.

The JSON describes static firmware addresses, never the open drive or handles.
An initial prefix containing the L1, VFS and NTM tables suffices. This offline
comparison does not enable boot or claim to validate power or task handoff.
"""

import argparse
import json
from pathlib import Path
from typing import NamedTuple

from cx_live_bindings import ENTRIES, LOADS
from cx_stock_bindings import BASE, OPERATIONS, call, literal, rel_table, word


class Sites(NamedTuple):
    ram_mib: int
    constructor: int
    mount: int
    ntm_ref: int


# Per-release sites, not a uniform displacement between CAS and non-CAS.
SITES = {
    0x102DBF20: Sites(32, 0x103972AC, 0x1036BD1C, 0x10388390),  # CM 3.1.0.392
    0x103B1860: Sites(64, 0x10470CF0, 0x1044499C, 0x10461294),  # CX 4.5.0.1180
    0x103B1E60: Sites(64, 0x104712F0, 0x10444F9C, 0x10461894),  # CX CAS
}


def layout(data: bytes) -> dict[str, object]:
    signature = word(data, BASE + 32)
    if signature not in SITES:
        raise ValueError("unknown stock OS")
    profile = SITES[signature]
    limit = BASE + ((profile.ram_mib - 2) << 20)
    maps = [
        ttbr
        for ttbr in range(BASE, BASE + len(data) - 16383, 16384)
        if all(word(data, ttbr + 4 * (a >> 20)) == a | 0xC1E for a in range(BASE, limit, 1 << 20))
    ]
    if len(maps) != 1:
        raise ValueError("expected one stock identity map")

    def slot(name: str) -> int:
        return literal(data, profile.mount + LOADS[name] - ENTRIES["PNL_NATIVE_MOUNT"])

    rel = rel_table(data, profile.constructor)
    mount, drivers = slot("MOUNTS"), slot("DRIVERS")
    device = word(data, mount + 8)
    if (
        word(data, drivers) != 0x004C4552
        or word(data, mount) != drivers + 20
        or word(data, mount + 4) != drivers
        or word(data, mount + 32) != 0x78660041
        or word(data, mount + 36) != 0x00303030
        or any(word(data, drivers + 20 + i * 4) != op for i, op in enumerate(rel))
    ):
        raise ValueError("REL registration differs from mounted VFS")
    fx = [word(data, device + 4 * i) for i in range(5)]
    if any(
        not BASE <= op < profile.constructor or op & 3 or word(data, device - 44 + 4 * i) != op
        for i, op in enumerate(fx)
    ):
        raise ValueError("invalid FlashFX operations")
    ntm = literal(data, profile.ntm_ref)
    if (
        word(data, ntm) != 0x8FFF1000
        or word(data, ntm + 4) != 0x81000000
        or word(data, ntm + 8) & 65535 != 1
    ):
        raise ValueError("uninitialized NAND interface")
    flush = rel[OPERATIONS["FLUSH"]]
    release = call(data, flush + 0xDC)
    drive_head = literal(data, release - 0x230)
    if drive_head != literal(data, release + 0x26C) or not BASE <= drive_head < limit:
        raise ValueError("inconsistent drive list references")
    return {
        "signature": signature,
        "ram_bytes": profile.ram_mib << 20,
        "ttbr": maps[0],
        "identity_end": limit,
        "mount": mount,
        "drivers": drivers,
        "locks": slot("LOCKS"),
        "files": slot("FILES"),
        "drive_head": drive_head,
        "release": release,
        "ntm": ntm,
        "open": rel[OPERATIONS["OPEN"]],
        "rel_ops": rel,
        "fx_ops": fx,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ram", type=Path)
    try:
        print(json.dumps(layout(parser.parse_args().ram.read_bytes()), indent=2))
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
