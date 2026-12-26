"""Exercise the live CX VFS handoff and rollback on an initialized model."""

import argparse
import json
import struct
import subprocess
import tempfile
from pathlib import Path

from cx_live_bindings import headers
from cx_stock_bindings import bindings
from test_cx_stock import END, FIXTURE, ROOT, START, prepare, run


def compile_case(work: Path, data: bytes) -> Path:
    selected, expected = headers(data)
    stock = bindings(data)
    for key in ("PN_STOCK31_OPEN", "PN_STOCK31_CLOSE"):
        selected += f"#define {key} {stock[key]:#x}u\n"
    (work / "selected.h").write_text(selected)
    (work / "expected_stock_code.h").write_text(expected)
    source = ROOT / "src/launcher_v2"
    elf = work / "live.elf"
    binary = work / "live.bin"
    subprocess.run(
        [
            "arm-none-eabi-gcc",
            "-std=c11",
            "-mcpu=arm926ej-s",
            "-marm",
            "-ffreestanding",
            "-fno-builtin",
            "-Os",
            "-ffunction-sections",
            "-fdata-sections",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-nostdlib",
            f"-Wl,-T,{FIXTURE / 'cx_rel_disk.ld'}",
            "-Wl,--gc-sections,--defsym=result=0x13810000",
            "-include",
            work / "selected.h",
            f"-I{work}",
            f"-I{source}",
            f"-I{ROOT / 'src/cx64_boot'}",
            f"-I{ROOT / 'legacy/CM24/source/boot/include'}",
            FIXTURE / "cx_live_vfs.c",
            source / "pn_live_vfs.c",
            "-lgcc",
            "-o",
            elf,
        ],
        check=True,
    )
    subprocess.run(["arm-none-eabi-objcopy", "-O", "binary", elf, binary], check=True)
    if binary.stat().st_size >= END - START:
        raise ValueError("fixture exceeds reserved model scratch")
    return binary


def check(harness: Path, snapshot: Path, work: Path) -> None:
    task, ram = prepare(harness, work, snapshot)
    report = work / "summary.json"
    initial = json.loads(report.read_bytes())
    result = work / "live.result"
    binary = compile_case(work, ram.read_bytes())
    run(
        harness,
        work,
        task,
        "--load",
        hex(START),
        binary,
        "--entry",
        hex(START),
        "--reg",
        "14",
        hex(END),
        "--stop-on-bad",
        "--stop-on-fault",
        "--max-instructions",
        "150000000",
        "--max-guest-us",
        "3000000",
        "--dump",
        "0x13810000",
        "160",
        result,
        stop=END,
        delta=True,
    )
    final = json.loads(report.read_bytes())
    record = struct.unpack("<40i", result.read_bytes())
    if (
        record[5] != 6
        or record[17:24] != (1, 0, 1, 1, 0, 1, 0)
        or record[24] == 0
        or record[25:27] != (1, 1)
        or record[32:40] != (0x4C560003, 0x4C560004, 0x4C560006, 0, 3, 0, -5309, 1)
    ):
        raise RuntimeError(
            f"native VFS handoff failed at stage {record[5]}, detail {record[6]:#x}, result {record[37:]}"
        )
    if (
        initial["registers"][13] != final["registers"][13]
        or (initial["cpsr"] ^ final["cpsr"]) & 0xFF
        or record[2:5] != record[29:32]
    ):
        raise RuntimeError("stack, processor mode, interrupts or translation state changed")
    print(
        "CX stock: occupied file preserved, logger closed, A detached and remounted, logger and file reopened."
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("harness", type=Path)
    parser.add_argument("snapshot", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as directory:
        check(args.harness.resolve(), args.snapshot.resolve(), Path(directory))


if __name__ == "__main__":
    main()
