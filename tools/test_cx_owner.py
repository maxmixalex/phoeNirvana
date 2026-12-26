"""Transfer a running CX desktop volume to the SI-3 resident on the same CPU."""

import argparse
import json
import struct
import subprocess
import tempfile
from pathlib import Path

from build_cx_resident import ARM, ROOT, SHARED
from cx_live_bindings import headers
from test_cx_resident import TABLE, make_mmu
from test_cx_stock import END, START, instance_header, instance_option, prepare, run

# Model-only free RAM in the current GUI snapshot. The guest is not loaded.
PACKED = SHARED - (2 << 20)
SRC = ROOT / "src"
L = SRC / "launcher_v2"
SC = SRC / "stock_container"
SI3 = SRC / "si3_runtime"
DISK = SRC / "boot_storage"
TEST = ROOT / "tests/model"


def compile_test(cap: Path, work: Path, pair: tuple[str, str]) -> None:
    meta = json.loads((cap / "capsule.json").read_bytes())
    pages = cap / "pages.bin"
    if meta["shared"] != {"lo": SHARED, "hi": SHARED + 0x4000}:
        raise ValueError("requires the separately linked stock resident")
    (work / "tables.bin").write_bytes(make_mmu(meta["pages"], pages.stat().st_size, packed=PACKED))
    (work / "selection.h").write_text(instance_header(pair))
    gate = work / "gate.elf"
    subprocess.run(
        [
            *ARM,
            "-fdata-sections",
            f"-Wl,-T,{TEST / 'cx_owner.ld'}",
            SI3 / "gateway.c",
            SI3 / "gateway.S",
            "-o",
            gate,
        ],
        check=True,
    )
    symbols = {
        s[2]: int(s[0], 16)
        for line in subprocess.check_output(["arm-none-eabi-nm", gate], text=True).splitlines()
        if len(s := line.split()) == 3
    }
    binary = work / "gate.bin"
    subprocess.run(["arm-none-eabi-objcopy", "-O", "binary", gate, binary], check=True)
    data = bytearray(binary.read_bytes().ljust(0x4000, b"\0"))
    cfg = symbols["pnsg_config"] - SHARED
    if len(data) != 0x4000 or struct.unpack_from("<I", data, cfg)[0] != 0x33475350:
        raise ValueError("unexpected gateway")
    struct.pack_into(
        "<5I", data, cfg + 4, TABLE, meta["stack_top"], meta["entry"], meta["epoch"], 0
    )
    binary.write_bytes(data)
    elf = work / "owner.elf"
    subprocess.run(
        [
            *ARM,
            "-fdata-sections",
            "-ffunction-sections",
            f"-Wl,-T,{ROOT / 'tests/model/cx_rel_disk.ld'},--gc-sections,--just-symbols={gate}",
            "-include",
            work / "live.h",
            "-include",
            cap / "selected.h",
            f"-DPACKED={PACKED:#x}u",
            f"-I{work}",
            f"-I{cap}",
            f"-I{L}",
            f"-I{DISK}",
            f"-I{SI3}",
            f"-I{SRC / 'cx64_boot'}",
            f"-I{ROOT / 'legacy/CM24/source/boot/include'}",
            TEST / "cx_owner.c",
            L / "pn_cx_storage.c",
            SRC / "launcher_v2/pn_live_vfs.c",
            DISK / "pn_cx_disk.c",
            SC / "stock31_selected.c",
            SC / "pnsc_transaction.c",
            "-lgcc",
            "-o",
            elf,
        ],
        check=True,
    )
    subprocess.run(["arm-none-eabi-objcopy", "-O", "binary", elf, work / "owner.bin"], check=True)
    if (work / "owner.bin").stat().st_size >= END - START:
        raise ValueError("owner fixture too large")


def exercise(harness: Path, cap: Path, work: Path, task: Path) -> None:
    run(
        harness,
        work,
        task,
        "--load",
        hex(PACKED),
        cap / "pages.bin",
        "--load",
        hex(TABLE),
        work / "tables.bin",
        "--load",
        hex(SHARED),
        work / "gate.bin",
        "--load",
        hex(START),
        work / "owner.bin",
        "--entry",
        hex(START),
        "--reg",
        "14",
        hex(END),
        "--stop-on-bad",
        "--stop-on-fault",
        "--max-instructions",
        "500000000",
        "--max-guest-us",
        "6000000",
        "--dump",
        "0x13810000",
        "384",
        work / "report",
        "--dump",
        "0x13811000",
        "2048",
        work / "sector",
        "--dump",
        hex(PACKED),
        str((cap / "pages.bin").stat().st_size),
        work / "end.bin",
        stop=END,
        delta=True,
    )
    report = struct.unpack("<16i", (work / "report").read_bytes()[:64])
    live = struct.unpack("<27i", (work / "report").read_bytes()[256:364])
    if (
        report[0] != 100
        or report[1]
        or report[2] <= 0
        or report[3:] != (0, 0, 0, 4, 0, 1, 0, 0x4C560004, 0, 0, 0, -5309, -5321)
        or live[5] != 7
        or live[17:24] != (1, 0, 1, 0, 0, 0, 0)
        or live[25] != bool(live[24])
        or live[26]
    ):
        raise RuntimeError(f"ownership transfer failed {report}, VFS {live[5:7]}")
    meta = json.loads((cap / "capsule.json").read_bytes())
    offsets = {row["va"]: row["offset"] for row in meta["pages"]}
    end = (work / "end.bin").read_bytes()

    def locate(symbol: str) -> int:
        addr = meta["symbols"][symbol]
        return int(offsets[addr & -4096] + (addr & 4095))

    rel = struct.unpack_from("<2I", end, locate("pnr_physical31_release_stats"))
    stats = struct.unpack_from("<9I", end, locate("pnr_stats"))
    phy = struct.unpack_from("<9I", end, locate("pnr_physical31_stats"))
    if (
        rel != (1, 4)
        or stats != (0, 0, 0, 0, 4, 4, 1, 0, 1)
        or phy[:5] != (4, 0, 0, 0, 0)
        or phy[8]
    ):
        raise RuntimeError(f"unreleased resident {stats} {phy} {rel}")
    summary = json.loads((work / "summary.json").read_bytes())
    if (
        summary["cpsr"] & 0xC0 != 0xC0
        or summary["control"] != live[2]
        or summary["ttbr"] != live[3]
    ):
        raise RuntimeError("stock CPU ownership changed")
    print(
        f"{report[2]} sectors. Busy attempt preserved. Detached, read matched, flushed and released exactly once."
    )


def check(harness: Path, cap: Path, snapshot: Path, pair: tuple[str, str], work: Path) -> None:
    task, ram = prepare(harness, work, snapshot)
    data = ram.read_bytes()
    ram.unlink()
    selected, expected = headers(data)
    (work / "live.h").write_text(selected)
    (work / "expected_stock_code.h").write_text(expected)
    compile_test(cap, work, pair)
    for addr, path in (
        (PACKED, cap / "pages.bin"),
        (TABLE, work / "tables.bin"),
        (SHARED, work / "gate.bin"),
    ):
        offset = addr - 0x10000000
        if any(data[offset : offset + path.stat().st_size]):
            raise ValueError("stock model RAM already in use")
    exercise(harness, cap, work, task)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    for field in ("harness", "cap", "snapshot"):
        parser.add_argument(field, type=Path)
    instance_option(parser)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as d:
        check(
            args.harness.resolve(),
            args.cap.resolve(),
            args.snapshot.resolve(),
            args.instance,
            Path(d),
        )


if __name__ == "__main__":
    main()
