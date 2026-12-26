"""Build a private CX 4.5 ARM resident. Never distribute the resulting stock pages.

Use the cold RAM immediately before the first OS instruction for initializers.
Use the running OS RAM only for symbol resolution. No live object is imported.
"""

import argparse
import json
import re
import struct
import subprocess
import zlib
from pathlib import Path

from cx_stock_bindings import BASE, CX450, bindings, call, literal, rel_table, word

ROOT = Path(__file__).resolve().parents[1]
SC = ROOT / "src/stock_container"
SERVICE = ROOT / "src/resident"
PAGE = 4096
PRIVATE, CODE, SHARED = 0x13000000, 0x13100000, 0x13200000
DEVICE = ((0x81000000, 1 << 24), (0x8FFF1000, PAGE), (0x900A0000, PAGE))
# 4.5.0.1180 non-CAS. Include storage code between exercised branches, not
# only executed basic blocks. Missing pages fault in the dedicated MMU test.
RANGES = (
    (0x10057000, 0x10058000, "rx"),
    (0x10159000, 0x1015A000, "rx"),
    (0x10332000, 0x1033A000, "rx"),
    (0x103B0000, 0x103B4000, "rx"),
    (0x10433000, 0x10492000, "rx"),
    (0x104C0000, 0x104C3000, "rx"),
    (0x10A97000, 0x10A98000, "r"),
    (0x10AD8000, 0x10AE0000, "r"),
    (0x11294000, 0x11295000, "r"),
    (0x112AA000, 0x112AB000, "r"),
    (0x112AB000, 0x112AC000, "rw"),
)
ZERO = (0x11349000, 0x11387000, 0x113F4000, 0x11407000, 0x1143C000)
# The same ABI as build_si3_resident.py. These symbols belong to the private
# service's copies of REL/FX routines. No mapping points to the original OS.
ADAPTERS = {
    "pnr_allocate": (0x10458D34, 0x1048BD14),
    "pnr_free": (0x10458DA0, 0x1048FD3C),
    "pnr_os_allocate": (0x10338C80,),
    "pnr_lock_create": (0x10490578, 0x10337458),
    "pnr_lock_destroy": (0x10490550, 0x103375FC),
    "pnr_lock_acquire": (0x104904EC, 0x10337528),
    "pnr_lock_release": (0x104904C4, 0x103373E0),
    "pnr_diagnostic": (0x10457AB8, 0x1048981C),
    "pnr_deny": (0x1046E548,),
    "pnr_physical31_deny_format": (0x1046B970,),
}
FIXTURE = r"A:\documents\pnst-cx-test.tns"
SEED = r"A:\documents\cx-test.tns"
ARM = [
    "arm-none-eabi-gcc",
    "-std=c11",
    "-mcpu=arm926ej-s",
    "-marm",
    "-Os",
    "-ffreestanding",
    "-fno-builtin",
    "-fno-stack-protector",
    "-fno-lto",
    "-nostdlib",
    "-fno-unwind-tables",
    "-fno-asynchronous-unwind-tables",
    "-Wall",
    "-Wextra",
    "-Werror",
    f"-I{SERVICE}",
    f"-I{SC}",
    f"-I{ROOT / 'src/virtual_disk'}",
    "-DPN_RESIDENT_FORMAT3=1",
    "-DPNR_PHYSICAL31=1",
]


def outer_sectors(data: bytes, header: dict[str, int]) -> int:
    """Read the geometry populated by the running FlashFX driver for drive 0."""
    driver = word(data, header["PNR31_FX_DRIVER_SLOT"])
    disk = word(data, driver + 8)
    # Same native disk layout used by pnr_physical31_setup. The logical
    # geometry begins at +0x34. Use its sector count rather than raw NAND
    # capacity, which also covers blocks unavailable to the mounted volume.
    if word(data, disk) != driver or word(data, disk + 12) != header["PNR31_VBF_SLOT"]:
        raise ValueError("uninitialized stock drive")
    sector_size = word(data, disk + 0x40)
    count = word(data, disk + 0x44)
    if sector_size != 2048 or not 0 < count <= 0xFFFFFFFF // sector_size:
        raise ValueError("unsupported stock geometry")
    return count


def identity(disk: Path | None) -> tuple[bytes, int]:
    if disk is None:
        return b"pnst-cx-test".ljust(16, b"\0"), 5
    with disk.open("rb") as f:
        h = bytearray(f.read(2048))
    if len(h) != 2048 or h[:8] != b"PNSTX03\0":
        raise ValueError("missing PNST header")
    version, page, sector, n, burst, offset = struct.unpack_from("<6I", h, 8)
    check = struct.unpack_from("<I", h, 52)[0]
    struct.pack_into("<I", h, 52, 0)
    if (
        (version, page, sector, burst, offset) != (3, 2048, 2048, 4, 22528)
        or not 0 < n <= (0x7FFFFFFF - offset) // sector
        or offset + sector * n != disk.stat().st_size
        or zlib.crc32(h) != check
        or not any(h[32:48])
        or h[48:] != b"\1" + bytes(1999)
    ):
        raise ValueError("invalid PNST header or geometry")
    return bytes(h[32:48]), n


def compile_arm(
    out: Path,
    header: dict[str, int],
    uuid: bytes,
    sectors: int,
    path: str,
    *,
    shared: int = SHARED,
) -> dict[str, int]:
    if not re.fullmatch(r"A:\\(?:[^:/\\\x00-\x1f]+\\)*[^:/\\\x00-\x1f]+", path) or any(
        p in (".", "..") for p in path.split("\\")
    ):
        raise ValueError("expected a native absolute drive A file path")
    if len(path.encode()) >= 128:
        raise ValueError("path must fit the resident's native field")
    config = out / "selected.h"
    values = header | {
        "PNR_PRIVATE_LO": PRIVATE,
        "PNR_SHARED_LO": shared,
        "PNR_STORAGE_SECTORS": sectors,
    }
    config.write_text(
        "".join(f"#define {key} {val:#010x}u\n" for key, val in values.items())
        + "#define PNR_STORAGE_UUID "
        + ",".join(map(str, uuid))
        + "\n"
        + '#define PNR_DISK_PATH "'
        + "".join(f"\\{b:03o}" for b in path.encode())
        + '"\n',
        encoding="ascii",
    )
    elf = out / "resident.elf"
    linker = f"--defsym=PNR_CODE_ADDRESS={CODE:#x},--defsym=PNR_PRIVATE_ADDRESS={PRIVATE:#x}"
    legacy = ROOT / "legacy/CM24/source/boot/compressed"
    nest = ROOT / "src/nest"
    sources = [
        *(
            SERVICE / (unit + ".c")
            for unit in (
                "resident31",
                "resident31_config",
                "resident_window",
                "resident_format3",
                "resident_physical31",
            )
        ),
        SERVICE / "model_transport.S",
        *(
            SC / (unit + ".c")
            for unit in (
                "stock_container",
                "rel31_file_service",
                "pnsc_transaction",
                "pnst_rel31_io",
                "pnst_rel31_cycle",
                "pnst_rel31_flush",
            )
        ),
        *(
            nest / ("pn_nest_" + unit + ".c")
            for unit in (
                "path",
                "rel31",
                "stock31",
                "capacity",
                "commit31",
                "journal31",
                "claim",
                "claim_native",
            )
        ),
        legacy / "vendor/7zip/Sha256.c",
        legacy / "memory.c",
    ]
    # As on CM, keep public entry points in ARM and use Thumb-1 internally.
    common: list[str | Path] = [
        *ARM,
        "-include",
        config,
        "-DPN_RESIDENT_NEST=1",
        "-DPN_SI34_NATIVE_WINDOWS=1",
        "-DPNR_FX_FULL_TRANSFER=1",
        "-DPN_RESIDENT_NEST_CUSTODY=1",
        "-DZ7_SFX",
        f"-I{legacy}",
        f"-I{legacy / 'freestanding'}",
        "-ffunction-sections",
        "-fdata-sections",
    ]
    objects = []
    for source in sources:
        flags = []
        if source.suffix == ".c" and source.is_relative_to(ROOT / "src"):
            flags = ["-mthumb", "-mthumb-interwork", "-DPN_RESIDENT_COMPACT=1"]
        if source.name == "pn_nest_stock31.c":
            flags.append("-fno-inline-functions-called-once")
        obj = out / (source.stem + ".o")
        subprocess.run([*common, *flags, "-c", source, "-o", obj], check=True)
        objects.append(obj)
    retain = [
        *ADAPTERS,
        "pnr_initialize",
        "pnr_runtime_reset",
        "pnr_runtime_consistent",
        "pnr_model_transport",
        "pnr3_layout",
        "pnr_nest_layout",
        "pnr_nest_commit_protocol",
        "pnr_nest_custody_protocol",
        "pnr_ndless_resource_protocol",
        "pnnest_rel31_observer_protocol",
        "pnnest_rel31_first_lower",
        "pnnest_rel31_next_lower",
    ]
    subprocess.run(
        [
            *ARM,
            f"-Wl,{linker},-T,{SERVICE / 'resident31.ld'},--gc-sections",
            *(f"-Wl,--undefined={n}" for n in retain),
            *objects,
            "-o",
            elf,
            "-lgcc",
        ],
        check=True,
    )
    table = subprocess.check_output(["arm-none-eabi-nm", "-n", elf], text=True)
    symbols = {f[2]: int(f[0], 16) for row in table.splitlines() if len(f := row.split()) == 3}
    subprocess.run(["arm-none-eabi-objcopy", "-O", "binary", elf, out / "code.bin"], check=True)
    return symbols


def service_pages(
    cold: bytes, out: Path, syms: dict[str, int], optimized: bool
) -> dict[int, tuple[bytes, str]]:
    pages = {
        va: (cold[va - BASE : va - BASE + PAGE], perm)
        for a, b, perm in RANGES
        for va in range(a, b, PAGE)
    }
    for name, entries in ADAPTERS.items():
        for addr in entries:
            va = addr & -PAGE
            data, perm = pages[va]
            p = addr - va
            pages[va] = (
                data[:p] + struct.pack("<II", 0xE51FF004, syms[name]) + data[p + 8 :],
                perm,
            )
    # New resident virtual addresses lie outside ARM BL range. Keep a
    # pair of private veneers near REL and preserve the original arguments,
    # result and caller return address at both enumeration call sites.
    stubs = bytearray(PAGE)
    base = 0x10492000
    for off, pc, lower, name in (
        (0, 0x1046FE00, 0x10476900, "pnnest_rel31_first_lower"),
        (8, 0x10470044, 0x10476A4C, "pnnest_rel31_next_lower"),
    ):
        if call(cold, pc) != lower or syms[name] & 3 or base in pages:
            raise ValueError("unexpected REL enumeration ABI")
        struct.pack_into("<II", stubs, off, 0xE51FF004, syms[name])
        page, offset = pc & -PAGE, pc % PAGE
        data, perm = pages[page]
        branch = struct.pack("<I", 0xEB000000 | ((base + off - pc - 8) // 4))
        pages[page] = (data[:offset] + branch + data[offset + 4 :], perm)
    pages[base] = (bytes(stubs), "rx")
    if optimized:
        table = literal(cold, 0x10447EC4)
        if (
            table != 0x10AD8834
            or word(cold, 0x10447EB0) != 0xEA000023
            or word(cold, 0x10447F50) != 0xE55B0010
        ):
            raise ValueError("unexpected stock ECC layout")
        obj = out / "loop.o"
        subprocess.run(
            [
                "arm-none-eabi-as",
                "--defsym",
                f"PNR_ECC_PARITY={table}",
                SERVICE / "cm31_ecc_register_loop.S",
                "-o",
                obj,
            ],
            check=True,
        )
        subprocess.run(["arm-none-eabi-objcopy", "-O", "binary", obj, out / "loop.bin"], check=True)
        loop = (out / "loop.bin").read_bytes()
        if len(loop) != 160:
            raise ValueError("unexpected ECC loop extent")
        old, perm = pages[0x10447000]
        pages[0x10447000] = (old[:0xEB0] + loop + old[0xF50:], perm)
    data = (out / "code.bin").read_bytes()
    if (
        len(data) > 0x10000
        or syms["__pnr_bss_start"] != PRIVATE
        or syms["__pnr_private_end"] > PRIVATE + 0xFB000
    ):
        raise ValueError("invalid code or BSS mapping")
    for n in range(0, len(data), PAGE):
        pages[CODE + n] = (data[n : n + PAGE].ljust(PAGE, b"\0"), "rx")
    for va in (
        *ZERO,
        *range(PRIVATE, syms["__pnr_private_end"], PAGE),
        *range(PRIVATE + 0xFC000, PRIVATE + 0x100000, PAGE),
    ):
        pages[va] = (bytes(PAGE), "rw")
    return pages


def build(
    cold_ram: Path,
    init_ram: Path,
    out: Path,
    disk: Path | None,
    path: str,
    optimized: bool,
    *,
    shared: int = SHARED,
) -> None:
    cold = cold_ram.read_bytes()
    if len(cold) < 0x12AC000 or word(cold, BASE + 32) != CX450:
        raise ValueError("expected the non-CAS 4.5 cold image")
    init = init_ram.read_bytes()
    header = bindings(init)
    # CX and CM share the five-argument FX operation. Check the full-count
    # compare and short-transfer return before binding the same yield point.
    if (
        struct.unpack_from("<III", cold, 0x448A8C) != (0xE15B22B2, 0xE51B3010, 0xE1520003)
        or word(cold, 0x10448AB8) != 0xFFFFF425
    ):
        raise ValueError("unrecognized FX completion")
    ops = rel_table(cold, 0x10470CF0)
    if (ops[9], *ops[15:21], ops[23]) != (
        0x1046FC1C,
        0x1046F7CC,
        0x1046F994,
        0x1046F690,
        0x1046FCD0,
        0x1046FF3C,
        0x104700E8,
        0x1046E6C4,
    ) or word(cold, 0x1047324C) != 0xE92D4800:
        raise ValueError("unsupported REL namespace operations")
    header["PNNS_REL_PROFILE"] = CX450
    header["PNNS_DRIVE_HEAD"] = literal(cold, 0x1048CB8C)
    header["PNR_OUTER_SECTORS"] = outer_sectors(init, header)
    if any(
        cold[a - BASE : b - BASE] != init[a - BASE : b - BASE] for a, b, p in RANGES if p == "rx"
    ):
        raise ValueError("different stock code in the two snapshots")
    uuid, sectors = identity(disk)
    path = path or (SEED if disk else FIXTURE)
    out.mkdir(mode=0o700)
    syms = compile_arm(out, header, uuid, sectors, path, shared=shared)
    pages = service_pages(cold, out, syms, optimized)
    rows = []
    with (out / "pages.bin").open("xb") as f:
        for va, (data, permissions) in sorted(pages.items()):
            rows.append(
                {
                    "va": va,
                    "bytes": PAGE,
                    "offset": f.tell(),
                    "permissions": permissions,
                }
            )
            f.write(data)
    # Embed offsets only, so the same resident serves all menu capacities
    # and can follow the launcher when its parent directory changes.
    if disk:
        order = {va: i * PAGE for i, va in enumerate(sorted(pages))}

        def locate(va: int, length: int) -> int:
            addr = va & -PAGE
            offset = order[addr] + va - addr
            end = va + length - 1
            if order[end & -PAGE] + end % PAGE != offset + length - 1:
                raise ValueError("noncontiguous resident data")
            return offset

        ident = locate(syms["pnr_configuration"] + 24, 24)
        authority = locate(syms["pnr_nest_authority"], 528)
        path_at = locate(syms["pnr_disk_path"], 128)
        initial = uuid + struct.pack("<II", 1, sectors)
        packed = (out / "pages.bin").read_bytes()
        if packed[ident : ident + 24] != initial or packed[
            path_at : path_at + 128
        ] != path.encode().ljust(128, b"\0"):
            raise ValueError("resident disk ABI differs from linked symbols")
        (out / "cx_disk_link.h").write_text(
            '#pragma once\n#include "pn_cx_disk.h"\n'
            f"#define PN_CX_NEST_OFFSET {authority}u\n"
            "static const struct pn_cx_binding pn_cx_layout={"
            f"{len(packed)},{ident},{path_at},{{" + ",".join(map(str, initial)) + "}};\n"
        )
    result = {
        "schema": "phoe-cx450-resident/1",
        "pages": rows,
        "entry": syms["pnr_service_entry"],
        "window": syms["pnr_window_binding"],
        "private": PRIVATE,
        "stack_top": PRIVATE + 0x100000,
        "shared": {"lo": shared, "hi": shared + 0x4000},
        "device_regions": [{"va": a, "pa": a, "bytes": n} for a, n in DEVICE],
        "symbols": syms,
        "configuration": syms["pnr_configuration"],
        "epoch": 83,
        "container_format": 3,
        "storage_identity": {"uuid": uuid.hex(), "sectors": sectors},
        "native_path": path,
        "outer_sectors": header["PNR_OUTER_SECTORS"],
        "optimized_ecc": optimized,
    }
    (out / "capsule.json").write_text(json.dumps(result, indent=2) + "\n")
    print(f"{len(rows)} private pages, {sectors} logical sectors")


def main() -> None:
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("cold_ram", type=Path)
    cli.add_argument("init_ram", type=Path)
    cli.add_argument("output", type=Path)
    cli.add_argument("--disk", type=Path)
    cli.add_argument("--native-path", default="")
    cli.add_argument("--stock-ecc", action="store_true")
    a = cli.parse_args()
    build(a.cold_ram, a.init_ram, a.output, a.disk, a.native_path, not a.stock_ecc)


if __name__ == "__main__":
    main()
