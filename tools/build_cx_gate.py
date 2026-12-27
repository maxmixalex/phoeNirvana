"""Link the non-CAS virtual disk and CX resident through the same ARM926 gateway."""

import argparse
import json
import struct
import subprocess
from pathlib import Path
from typing import Any

from build_cx_resident import ARM, DEVICE, PAGE, ROOT, build, identity
from resident_pages import map_poll, small_page
from test_cx_stock import instance_option

SHARED = 0x11538000
PACKED = 0x11540000
TABLE = 0x116B0000
LIMIT = 0x116C0000
SI3 = ROOT / "src/si3_runtime"


def table(rows: list[dict[str, Any]], *, test_guest: bool = False) -> bytes:
    """Map only stock capsule pages, physical devices and the four shared pages."""
    start = 0x13400000 if test_guest else TABLE
    data = bytearray(16384)

    def set_word(pos: int, value: int) -> None:
        if struct.unpack_from("<I", data, pos)[0]:
            raise ValueError("duplicate page mapping")
        struct.pack_into("<I", data, pos, value)

    def small(va: int, pa: int, writable: bool) -> None:
        entry = (va >> 20) * 4
        l2 = struct.unpack_from("<I", data, entry)[0]
        if not l2:
            l2 = (start + len(data)) | 1
            set_word(entry, l2)
            data.extend(bytes(1024))
        if l2 & 3 != 1 or (va | pa) & 4095:
            raise ValueError("invalid small page")
        pos = (l2 & -1024) - start + ((va >> 12) & 255) * 4
        set_word(pos, small_page(pa, writable, private=PACKED <= pa < TABLE))

    for va in range(SHARED, SHARED + 0x4000, PAGE):
        small(va, va, True)
    if test_guest:
        # Test code, stack and private buffers. No NAND or resident mappings.
        set_word(0x133 * 4, 0x13300402)
    else:
        if len(rows) * PAGE > TABLE - PACKED:
            raise ValueError("capsule overlaps page tables")
        for i, row in enumerate(rows):
            if row["offset"] != i * PAGE:
                raise ValueError("bad page offset")
            small(row["va"], PACKED + i * PAGE, row["permissions"] == "rw")
        for addr, length in DEVICE:
            if length == PAGE:
                small(addr, addr, True)
            else:
                for base in range(addr, addr + length, 1 << 20):
                    set_word((base >> 20) * 4, base | 0x402)
    if len(data) > LIMIT - TABLE:
        raise ValueError("resident table overlaps LCD reservation")
    return bytes(data)


def compile_gate(work: Path, *, animation: bool) -> tuple[bytearray, dict[str, int]]:
    """Compile the shared gateway for both source and packaged builds."""
    elf = work / "disk.elf"
    subprocess.run(
        [
            *ARM,
            "-DPN_GUEST_CAS=0",
            "-DPN_GUEST_RAM_MIB=64",
            "-DPN_SI3_RESIDENT",
            "-DPN_NEST_RUNTIME",
            "-DPN_SI34_NATIVE_WINDOWS=1",
            "-DPN_SPLIT_GATE=1",
            "-DPN_IRQ_PROBE",
            *(["-DPN_SI3_BOOT_PROGRESS", "-Wl,--defsym=pnna_tick=0x116c9000"] if animation else []),
            "-fdata-sections",
            f"-Wl,-T,{SI3 / 'cx_gate.ld'},-z,max-page-size=4096",
            ROOT / "src/si2_runtime/model_boot_disk.c",
            ROOT / "src/virtual_disk/pnvb_block.c",
            SI3 / "gateway.c",
            SI3 / "native_window.S",
            SI3 / "native_window.c",
            "-o",
            elf,
        ],
        check=True,
    )
    output = subprocess.check_output(["arm-none-eabi-nm", "-n", elf], text=True)
    symbols = {
        row[2]: int(row[0], 16) for line in output.splitlines() if len(row := line.split()) == 3
    }
    binary = work / "disk.bin"
    subprocess.run(["arm-none-eabi-objcopy", "-O", "binary", elf, binary], check=True)
    data = bytearray(binary.read_bytes().ljust(0x4000, b"\0"))
    return data, symbols


def link(cap: Path, work: Path, disk: Path, *, animation: bool = False) -> None:
    meta = json.loads((cap / "capsule.json").read_bytes())
    if meta["shared"] != {"lo": SHARED, "hi": SHARED + 0x4000}:
        raise ValueError("resident and gateway addresses differ")
    _, sectors = identity(disk)
    data, symbols = compile_gate(work, animation=animation)
    binary = work / "disk.bin"
    cfg = symbols["pnsg_config"] - SHARED
    if len(data) != 0x4000 or struct.unpack_from("<I", data, cfg)[0] != 0x33475350:
        raise ValueError("unexpected gateway layout")
    struct.pack_into(
        "<5I",
        data,
        cfg + 4,
        TABLE,
        meta["stack_top"],
        meta["entry"],
        meta["epoch"],
        sectors,
    )
    struct.pack_into("<I", data, symbols["pnsi_sectors"] - SHARED, sectors)
    binary.write_bytes(data)
    pages = bytearray((cap / "pages.bin").read_bytes())
    entry = symbols["pnsg_window_yield"]
    va = meta["window"]
    row = next(item for item in meta["pages"] if item["va"] == va & -PAGE)
    base = row["offset"] + va % PAGE
    if (
        not SHARED <= entry < SHARED + 0x4000
        or entry & 3
        or va % PAGE > PAGE - 16
        or struct.unpack_from("<4I", pages, base) != (0x57474E50, 1, 0, 0)
    ):
        raise ValueError("resident/native IRQ handoff mismatch")
    struct.pack_into("<I", pages, base + 8, entry)
    if len(pages) != len(meta["pages"]) * PAGE:
        raise ValueError("invalid page packing")
    mapped = bytearray(table(meta["pages"]))
    map_poll(mapped, 0, cx=True)
    tables = bytes(mapped)
    (work / "resident.tbl").write_bytes(tables)
    (work / "resident.bin").write_bytes(pages.ljust(TABLE - PACKED, b"\0") + tables)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("cold_ram", "live_ram", "disk", "output"):
        parser.add_argument(name, type=Path)
    parser.add_argument("--animation", action="store_true")
    instance_option(parser)
    args = parser.parse_args()
    launcher, name = args.instance
    native_path = launcher.rpartition("\\")[0] + "\\" + name
    args.output.mkdir(mode=0o700)
    capsule = args.output / "cap"
    build(
        args.cold_ram,
        args.live_ram,
        capsule,
        args.disk,
        native_path,
        True,
        shared=SHARED,
    )
    link(capsule, args.output, args.disk, animation=args.animation)
