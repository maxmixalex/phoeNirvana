"""Exercise the live CX VFS handoff and rollback on an initialized model.

With --inputs, use the same host dispatcher and bindings as the unified launcher.
Supply one or more Firebird desktop snapshots with their live RAM and live.json
alongside them. Flash changes are private to this replay.
"""

import argparse
import json
import struct
import subprocess
import tempfile
from pathlib import Path

from cx_live_bindings import headers
from cx_stock_bindings import bindings
from test_cx_stock import END, FIXTURE, ROOT, START, Desktop, prepare, run


def compile_case(work: Path, data: bytes, inputs: Path | None = None) -> Path:
    source = ROOT / "src/launcher_v2"
    boot = ROOT / "legacy/CM24/source/boot"
    abi: list[str | Path] = []
    if inputs is not None:
        abi.extend(
            [
                "-DPN_UNIFIED",
                "-DPN_CX64_LCD",
                "-DPN_DISK_FAMILY",
                f"-I{inputs}/bindings",
                "-include",
                inputs / "bindings/live.h",
                "-include",
                inputs / "gate/cap/selected.h",
                boot / "src/platform_identity.c",
            ]
        )
    else:
        selected, expected = headers(data)
        stock = bindings(data)
        for key in ("PN_STOCK31_OPEN", "PN_STOCK31_CLOSE"):
            selected += f"#define {key} {stock[key]:#x}u\n"
        (work / "selected.h").write_text(selected)
        (work / "expected_stock_code.h").write_text(expected)
        abi.extend(["-include", work / "selected.h"])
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
            *abi,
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


def check(harness: Path, snapshot: Path, work: Path, inputs: Path | None = None) -> None:
    desktop = Desktop()
    logger = True
    if inputs is not None:
        from cx_host_services import gui_dispatch
        from phoeplatform.board import identify_word

        folder = snapshot.parent
        report = json.loads((folder / "live.json").read_bytes())
        with (folder / "live").open("rb") as stream:
            start = stream.read(0x400000)
        release = identify_word(int.from_bytes(start[32:36], "little"))
        if release.model != report["model"] or release.model not in ("cx", "cx-cas"):
            raise ValueError("stock product and model profile disagree")
        logger = not release.version.startswith("3.1.")
        desktop = Desktop(
            gui_dispatch(start),
            release.model,
            report["cx_identity_profile"]["asic_900a0000"],
            report["features"],
            folder,
        )
    task, ram = prepare(harness, work, snapshot, desktop=desktop)
    report = work / "summary.json"
    initial = json.loads(report.read_bytes())
    result = work / "live.result"
    binary = compile_case(work, ram.read_bytes() if inputs is None else b"", inputs)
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
        desktop=desktop,
    )
    final = json.loads(report.read_bytes())
    record = struct.unpack("<40i", result.read_bytes())
    if (
        record[5] != 6
        or record[17:24] != (1, 0, 1, 1, 0, 1, 0)
        or bool(record[24]) != logger
        or record[25:27] != (int(logger), int(logger))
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
    print(f"{snapshot}: busy volume refused, A detached and remounted, test file reopened")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("harness", type=Path)
    parser.add_argument("snapshot", type=Path, nargs="+")
    parser.add_argument("--inputs", type=Path, help="Unified launcher build inputs")
    args = parser.parse_args()
    inputs = args.inputs.resolve() if args.inputs else None
    for snapshot in args.snapshot:
        with tempfile.TemporaryDirectory() as directory:
            check(args.harness.resolve(), snapshot.resolve(), Path(directory), inputs)


if __name__ == "__main__":
    main()
