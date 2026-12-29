"""Run the REL/PNST cycle on a copy-on-write Firebird CX snapshot.

Supply a clean, initialized CX 4.5.0.1180 Choose Language snapshot. Passing
--boot1 and --nand requests a cold boot between journal commit and recovery.
Use the same raw NAND file that backs the input snapshot.
"""

import argparse
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SC = ROOT / "src/stock_container"
FIXTURE = ROOT / "tests/model"
GUI_PC = 0x102BF18C
START = 0x13800000
END = START + 0xFFF0


def instance(value: str) -> tuple[str, str]:
    """Return the model launcher path and one selected sibling basename."""
    parts = value.split("/")
    if (
        len(parts) != 2
        or any(not re.fullmatch(r"[a-z0-9_. -]{1,24}", s) or s.strip(" .") != s for s in parts)
        or parts[1] == "backup"
    ):
        raise argparse.ArgumentTypeError("expected a folder/name pair below Documents")
    return rf"A:\documents\{parts[0]}\launcher.tns", parts[1] + ".pnsc.tns"


def instance_option(cli: argparse.ArgumentParser) -> None:
    cli.add_argument(
        "--instance",
        type=instance,
        default="phoe/main",
        metavar="FOLDER/NAME",
        help="launcher folder and virtual disk stem below Documents (default phoe/main)",
    )


def instance_header(pair: tuple[str, str]) -> str:
    launcher, name = pair
    return (
        f"#define SELECTED_LAUNCHER {json.dumps(launcher)}\n"
        f"#define SELECTED_NAME {json.dumps(name)}\n"
    )


def compile_case(directory: Path, phase: str, seed: Path | None = None) -> Path:
    target = directory / phase
    sources = ("stock31_selected", "pnsc_transaction", "pnst_rel31_io", "pnst_rel31_flush")
    subprocess.run(
        [
            "arm-none-eabi-gcc",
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
            "-Wl,--gc-sections",
            "-o",
            target.with_suffix(".elf"),
            "-include",
            directory / "selected.h",
            f"-I{ROOT / 'src/resident'}",
            f"-I{SC}",
            f"-I{ROOT / 'src/virtual_disk'}",
            "-DPNST_REOPEN" if phase == "reopen" else "-DPNST_CUT_AFTER_COMMIT",
            *(
                [
                    f"-DPNST_SEED_BYTES={seed.stat().st_size}",
                    "-include",
                    str(directory / "instance.h"),
                    f"-I{ROOT / 'src/boot_storage'}",
                    str(ROOT / "src/boot_storage/pn_cx_disk.c"),
                ]
                if seed
                else []
            ),
            FIXTURE / "cx_rel_disk.c",
            *(SC / (unit + ".c") for unit in sources),
            ROOT / "legacy/CM24/source/boot/compressed/memory.c",
            "-lgcc",
        ],
        check=True,
    )
    binary = target.with_suffix(".bin")
    subprocess.run(
        ["arm-none-eabi-objcopy", "-O", "binary", target.with_suffix(".elf"), binary],
        check=True,
    )
    if binary.stat().st_size >= END - START:
        raise ValueError("fixture exceeds reserved model scratch")
    return binary


@dataclass(frozen=True)
class Desktop:
    pc: int = GUI_PC
    model: str = "cx"
    asic: int = 0x10000101
    features: int | None = None
    directory: Path | None = None


DEFAULT_DESKTOP = Desktop()


def run(
    harness: Path,
    work: Path,
    *args: str | Path,
    stop: int = 0,
    delta: bool = False,
    desktop: Desktop = DEFAULT_DESKTOP,
) -> None:
    env = os.environ.copy()
    if delta:
        env.update(PN_NAND_AUDIT=str(work / "nand.log"), PN_NAND_DELTA=str(work / "changes"))
    summary = work / "summary.json"
    command: list[str | Path] = [harness, "--model", desktop.model, "--cx-asic", hex(desktop.asic)]
    if desktop.features is not None:
        command.extend(["--features", hex(desktop.features)])
    if args[0] != "--boot1":
        command.append("--snapshot-in")
    with (work / "uart.log").open("wb") as out:
        subprocess.run(
            [*command, *args, "--summary", summary, *(["--stop-pc", hex(stop)] if stop else [])],
            env=env,
            cwd=desktop.directory,
            stdout=out,
            stderr=None,
            check=True,
        )
    state = json.loads(summary.read_bytes())
    if state["machine_resets"] or state["unsupported_accesses"]:
        raise RuntimeError("unexpected model reset or unsupported access")
    if stop and (state["stop_reason"] != "stop-pc" or state["pc"] != stop):
        raise RuntimeError(f"expected {stop:#x}, got {state['pc']:#x} ({state['stop_reason']})")
    if stop and not (
        0x18001000 <= state["registers"][13] < 0x18010000 and state["cpsr"] & 0x3F == 0x13
    ):
        raise RuntimeError("expected an ARM GUI task")


def prepare(
    harness: Path,
    work: Path,
    snapshot: Path,
    seed: Path | None = None,
    *,
    desktop: Desktop = DEFAULT_DESKTOP,
) -> tuple[Path, Path]:
    task, ram = work / "gui.snp", work / "ram"
    run(
        harness,
        work,
        snapshot,
        "--max-guest-us",
        "900000",
        "--max-instructions",
        "100000000",
        "--key-at-us",
        "80000",
        "6",
        "9",
        "1",
        "--key-at-us",
        "180000",
        "6",
        "9",
        "0",
        "--dump",
        "0x10000000",
        "0x4000000",
        ram,
        "--snapshot-out",
        task,
        stop=desktop.pc,
        desktop=desktop,
    )
    with ram.open("rb") as f:
        f.seek(START - 0x10000000)
        if f.read(0x28000) != bytes(0x28000):
            raise RuntimeError("the stock fixture scratch is already in use")
        if seed:
            f.seek(0x12500000 - 0x10000000)
            if f.read(seed.stat().st_size) != bytes(seed.stat().st_size):
                raise RuntimeError("the disk fixture scratch is already in use")
    return task, ram


def exercise(
    harness: Path, work: Path, snapshot: Path, phase: str, seed: Path | None = None
) -> None:
    task, ram = prepare(harness, work, snapshot, seed)
    result = work / "status"
    header = work / "selected.h"
    if phase == "commit":
        subprocess.run(
            [sys.executable, ROOT / "tools/cx_stock_bindings.py", ram, header], check=True
        )
    else:
        subprocess.run(
            [sys.executable, ROOT / "tools/cx_stock_bindings.py", ram, work / "cold.h"], check=True
        )
        if (work / "cold.h").read_bytes() != header.read_bytes():
            raise RuntimeError("stock driver bindings changed after cold boot")
    binary = compile_case(work, phase, seed)
    run(
        harness,
        work,
        task,
        "--load",
        hex(START),
        binary,
        *(["--load", "0x12500000", str(seed)] if seed else []),
        "--entry",
        hex(START),
        "--reg",
        "14",
        hex(END),
        "--stop-on-bad",
        "--stop-on-fault",
        "--max-instructions",
        "4000000000" if seed else "250000000",
        "--max-guest-us",
        "60000000" if seed else "6000000",
        "--dump",
        "0x13810000",
        "256",
        result,
        stop=END,
        delta=phase == "commit",
    )
    report = struct.unpack("<64i", result.read_bytes())
    if seed and report[0] == 100 and report[4] == seed.stat().st_size:
        print(f"copied {report[4]} bytes with stock REL, verified {report[25]} directories")
        return
    if report[0] != 100 or report[16:18] != (2, 2):
        raise RuntimeError(f"{phase} failed at step {report[0]}, stock results {report[1:16]}")
    print(f"{phase} matched four sectors at txid 2, native barriers {report[18]}", flush=True)


def updated_image(work: Path, original: Path) -> Path:
    if original.stat().st_size != 132 << 20:
        raise ValueError("expected an original 132 MiB image with OOB")
    child = work / "cold.img"
    shutil.copyfile(original, child)
    size = 2112 * 64
    with (work / "changes").open("rb") as changes, child.open("r+b") as out:
        tag, page, total, shift, count = struct.unpack("<8s4I", changes.read(24))
        if (tag, page, total, shift) != (b"PNDELTA1", 2112, 65536, 6) or not 0 < count <= 1024:
            raise ValueError("unrecognized Firebird flash delta")
        for _ in range(count):
            (block,) = struct.unpack("<I", changes.read(4))
            raw = changes.read(size)
            if block >= 1024 or len(raw) != size:
                raise ValueError("invalid flash block")
            out.seek(block * size)
            out.write(raw)
    return child


def main() -> None:
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("harness", type=Path)
    cli.add_argument("snapshot", type=Path)
    cli.add_argument("--boot1", type=Path)
    cli.add_argument("--nand", type=Path)
    cli.add_argument(
        "--seed", type=Path, help="copy a factory disk instead of the synthetic transaction"
    )
    cli.add_argument(
        "--output", type=Path, help="save the disposable NAND copy for the resident test"
    )
    instance_option(cli)
    args = cli.parse_args()
    if args.seed and (not args.output or args.boot1):
        cli.error("seed requires --output and cannot run the journal-only cold restart")
    if args.seed and not 22528 < args.seed.stat().st_size <= 0x1005800:
        cli.error("the model scratch accepts a factory disk of up to 16 MiB")
    if args.output and args.output.exists():
        cli.error("output must be a new file")
    if bool(args.boot1 or args.output) != bool(args.nand):
        cli.error("--boot1 or --output requires --nand")
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        if args.seed:
            (work / "instance.h").write_text(instance_header(args.instance), encoding="ascii")
        exercise(args.harness, work, args.snapshot, "commit", args.seed)
        if not args.nand:
            return
        cow = updated_image(work, args.nand)
        if args.output:
            with args.output.open("xb") as dest, cow.open("rb") as src:
                shutil.copyfileobj(src, dest)
            args.output.chmod(0o600)
        if args.boot1:
            cold = work / "cold.snp"
            run(
                args.harness,
                work,
                "--boot1",
                args.boot1.resolve(),
                "--flash",
                cow,
                "--max-guest-us",
                "65000000",
                "--max-instructions",
                "8000000000",
                "--max-wall-seconds",
                "1200",
                "--snapshot-out",
                cold,
            )
            exercise(args.harness, work, cold, "reopen")


if __name__ == "__main__":
    main()
