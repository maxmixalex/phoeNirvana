"""Bind a first-generation CX storage close to the exact paired gateway and resident.

The output has no launcher, UI, watchdog control or reset routine. The logger
close callback needs the guest's own pause/ack path before the entry is used.
"""

import argparse
import json
import struct
import subprocess
from pathlib import Path

from build_cx_gate import LIMIT, PACKED, SHARED, TABLE
from build_cx_resident import ARM, PAGE, ROOT

BASE = 0x116D0000
LIFE = ROOT / "src/lifecycle/cx64"


def symbols(elf: Path) -> dict[str, tuple[int, int]]:
    names = subprocess.check_output(["arm-none-eabi-nm", "-S", "--defined-only", elf], text=True)
    return {
        values[3]: (int(values[0], 16), int(values[1], 16))
        for line in names.splitlines()
        if len(values := line.split()) == 4
    }


def bind(gate: Path) -> dict[str, int]:
    cap = gate / "cap"
    data = (gate / "disk.bin").read_bytes()
    packed = (gate / "resident.bin").read_bytes()
    meta = json.loads((cap / "capsule.json").read_bytes())
    guest = symbols(gate / "disk.elf")
    resident = symbols(cap / "resident.elf")
    if len(data) != 0x4000 or PACKED + len(packed) > LIMIT:
        raise ValueError("invalid CX disk or capsule extent")
    rows = {r["va"]: r for r in meta["pages"]}

    def locate(name: str, size: int, permission: str = "rw") -> int:
        address, length = resident[name]
        if length != size:
            raise ValueError(f"resident size mismatch for {name}")
        page = address & -PAGE
        offset = rows[page]["offset"] - page
        for va in range(page, address + size, PAGE):
            row = rows[va]
            if row["permissions"] != permission or row["offset"] != va + offset:
                raise ValueError(f"unexpected resident layout for {name}")
        result = PACKED + address + offset
        if not PACKED <= result < result + size <= TABLE:
            raise ValueError(f"resident symbol outside packed pages: {name}")
        return int(result)

    result = {}
    for key, name in {
        "CONFIG": "pnsg_config",
        "BUSY": "pnsg_busy",
        "FAULT": "pnsg_fault",
        "CLOSED": "pnsg_closed",
        "READY": "pnsg_ready",
        "CALLS": "pnsg_calls",
        "REQUEST": "pnsg_request",
        "SHUTDOWN": "pnsg_shutdown",
        "HANDLES": "registered_handles",
        "FX_CLOSE": "disk_close",
    }.items():
        address, length = guest[name]
        if not SHARED <= address < address + length <= SHARED + len(data):
            raise ValueError(f"outside shared CX gateway: {name}")
        result[key] = address

    magic, table, stack, entry, epoch, sectors = struct.unpack_from(
        "<6I", data, result["CONFIG"] - SHARED
    )
    config = locate("pnr_configuration", 56, "rx")
    core = struct.unpack_from("<14I", packed, config - PACKED)
    if (
        (magic, table, stack, entry, epoch, sectors)
        != (
            0x33475350,
            TABLE,
            meta["stack_top"],
            resident["pnr_service_entry"][0],
            core[5],
            core[11],
        )
        or core[2:4] != (SHARED, SHARED + 0x4000)
        or core[12:] != (result["REQUEST"], guest["pnsg_payload"][0])
    ):
        raise ValueError("gateway and resident configuration differ")
    result.update(
        PRIVATE_TTBR=table,
        PRIVATE_STACK=stack,
        SERVICE_ENTRY=entry,
        EPOCH=epoch,
        SECTORS=sectors,
        HEAP_BYTES=resident["heap"][1],
    )
    for key, (name, length) in {
        "STATS": ("pnr_stats", 80),
        "PHYSICAL": ("pnr_physical31_stats", 36),
        "RELEASE": ("pnr_physical31_release_stats", 48),
        "CONTROLLER": ("pnr_physical31_last_controller", 4),
        "NAND": ("pnr_physical31_last_nand", 4),
        "LIFECYCLE": ("lifecycle", 4),
        "HEAP": ("heap", result["HEAP_BYTES"]),
        "LOCKS": ("locks", 128 * 12),
    }.items():
        result[key] = locate(name, length)
    return result


def build(gate: Path, output: Path) -> None:
    values = bind(gate)
    output.mkdir(mode=0o700)
    header = output / "outer_bindings.h"
    header.write_text(
        "#define PNOUT_INNER_RECEIPT ((uintptr_t)&pnret_cx64_inner_receipt)\n"
        "#define PNOUT_RESTART 0\n"
        + "".join(f"#define PNOUT_{k} {v:#x}u\n" for k, v in sorted(values.items()))
    )
    binary, elf = output / "close.bin", output / "close.elf"
    units = ("close_storage", "inner_return", "outer_return", "fs_sync", "namespace", "log_pause")
    subprocess.run(
        [
            *ARM,
            "-DPN_GUEST_CAS=0",
            "-DPN_GUEST_RAM_MIB=64",
            f"-DPNRET_FX_CLOSE={values['FX_CLOSE']:#x}u",
            "-ffunction-sections",
            "-fdata-sections",
            f"-I{output}",
            f"-Wl,--gc-sections,--build-id=none,-T,{LIFE / 'cx64_close_storage.ld'}",
            *(LIFE / f"cx64_{unit}.c" for unit in units),
            "-o",
            elf,
        ],
        check=True,
    )
    names = symbols(elf)
    exported = {
        name: names[name][0]
        for name in (
            "pn_cx_close_storage",
            "pn_cx_release_host",
            "pnret_cx64_outer_receipt",
            "pnret_cx64_inner_receipt",
            "pnlog_cx64_close_stream",
        )
    }
    if exported["pn_cx_close_storage"] != BASE or any("watchdog" in name for name in names):
        raise ValueError("unexpected storage-only close image")
    subprocess.run(["arm-none-eabi-objcopy", "-O", "binary", elf, binary], check=True)
    end = max(
        address + size for address, size in names.values() if BASE <= address < BASE + 0x10000
    )
    binary.write_bytes(binary.read_bytes().ljust(end - BASE, b"\0"))
    (output / "close.json").write_text(
        json.dumps({"base": BASE, "exports": exported, "bindings": values}, indent=2) + "\n"
    )


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("gate", type=Path)
    cli.add_argument("output", type=Path)
    arguments = cli.parse_args()
    build(arguments.gate, arguments.output)
