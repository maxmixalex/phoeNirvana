"""Test the CX 4.5 storage release on one CPU. No stock/guest OS launch or reset."""

import argparse
import json
import os
import struct
import subprocess
import tempfile
from pathlib import Path

from build_cx_close import BASE, LIFE, bind
from build_cx_gate import PACKED, SHARED, SI3, table
from build_cx_resident import ARM, PAGE, ROOT

GUEST, ENTRY, STOP = 0x13400000, 0x13300000, 0x1330FFF0


def guest_view(gate: Path) -> bytes:
    data = bytearray(table([], test_guest=True))

    def small(va: int, access: int) -> None:
        top = (va >> 20) * 4
        l2 = struct.unpack_from("<I", data, top)[0]
        if not l2:
            l2 = (GUEST + len(data)) | 1
            struct.pack_into("<I", data, top, l2)
            data.extend(bytes(1024))
        at = (l2 & ~1023) - GUEST + ((va >> 12) & 255) * 4
        if (l2 & 3) != 1 or struct.unpack_from("<I", data, at)[0]:
            raise ValueError("duplicate guest page")
        struct.pack_into("<I", data, at, va | access)

    # Synthetic guest VFS state. Map no NAND/MMIO in the guest view.
    for va in (
        0x1136C000,
        0x113AC000,
        0x11416000,
        0x11430000,
        0x11445000,
        0x11461000,
        0x11462000,
        0x11463000,
        0x1153C000,
    ):
        small(va, 0x552)
    for va in range(BASE, BASE + 0x10000, PAGE):
        small(va, 0x552)
    # Inspect only the resident's state pages after TTBR restoration. The real
    # service can modify them in its own address space, the caller cannot.
    cap = json.loads((gate / "cap/capsule.json").read_bytes())
    for row in cap["pages"]:
        if row["permissions"] == "rw" and cap["private"] <= row["va"] < cap["stack_top"] - 0x4000:
            small(PACKED + row["offset"], 2)
    return bytes(data)


def execute(harness: Path, gate: Path, close: Path, flash: Path, work: Path) -> None:
    fixture = ROOT / "tests/model"
    target = work / "driver.elf"
    driver = work / "driver.bin"
    bindings = bind(gate)
    if bindings != json.loads((close / "close.json").read_bytes())["bindings"]:
        raise ValueError("close component and current resident differ")
    subprocess.run(
        [
            *ARM,
            "-DPN_GUEST_CAS=0",
            "-DPN_GUEST_RAM_MIB=64",
            f"-I{close}",
            f"-I{LIFE}",
            f"-I{SI3}",
            f"-I{ROOT / 'src/save_service'}",
            f"-Wl,-T,{fixture / 'cx_resident.ld'},--just-symbols={gate / 'disk.elf'},--just-symbols={close / 'close.elf'}",
            fixture / "cx_resident.S",
            fixture / "cx_close.c",
            "-o",
            target,
        ],
        check=True,
    )
    subprocess.run(["arm-none-eabi-objcopy", "-O", "binary", target, driver], check=True)
    (work / "guest.tbl").write_bytes(guest_view(gate))
    env = dict(
        os.environ,
        PN_NAND_READONLY="1",
        PN_NAND_AUDIT=str(work / "audit"),
        PN_NAND_DELTA=str(work / "changes"),
    )
    command: list[str | Path] = [
        harness,
        "--model",
        "cx",
        "--cx-asic",
        "0x10000101",
        "--flash",
        flash,
        "--load",
        hex(SHARED),
        gate / "disk.bin",
        "--load",
        hex(PACKED),
        gate / "resident.bin",
        "--load",
        hex(BASE),
        close / "close.bin",
        "--load",
        hex(ENTRY),
        driver,
        "--load",
        hex(GUEST),
        work / "guest.tbl",
        "--entry",
        hex(ENTRY),
        "--reg",
        "13",
        "0x133fff00",
        "--reg",
        "14",
        hex(STOP),
        "--stop-pc",
        hex(STOP),
        "--stop-on-bad",
        "--stop-on-fault",
        "--max-instructions",
        "500000000",
        "--max-guest-us",
        "20000000",
        "--summary",
        work / "summary",
        "--dump",
        "0x13310000",
        "32",
        work / "result",
    ]
    subprocess.run(command, env=env, check=True)
    result = struct.unpack("<Ii6I", (work / "result").read_bytes())
    s = json.loads((work / "summary").read_bytes())
    if (
        s["stop_reason"] != "stop-pc"
        or s["pc"] != STOP
        or s["ttbr"] != GUEST
        or s["machine_resets"]
        or s["unsupported_accesses"]
        or result[:5] != (100, 0, 3, 127, 5)
    ):
        raise RuntimeError(f"{s['stop_reason']} pc={s['pc']:#x} ttbr={s['ttbr']:#x} reg={result}")
    print(
        f"Both aliases closed, CX resident released once; controller {result[5]:#x}, NAND {result[6]:#x}"
    )


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    for name in ("harness", "gate", "close", "flash"):
        cli.add_argument(name, type=Path)
    args = cli.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        execute(args.harness, args.gate, args.close, args.flash, Path(tmp))
