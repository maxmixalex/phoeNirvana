"""Retain the first-generation boot loader's hardware state for the CX model."""

import argparse
import json
import os
import struct
import subprocess
from pathlib import Path

from cx_guest.boot import BASE, HEADLESS, command
from cx_guest.display import display
from cx_guest.early import providers
from cx_guest.native import RECORD, STOCK_DATA, run_model

ASIC = "0x10000101"


def model(work: Path) -> list[str]:
    return [
        str(work / "firebird" / HEADLESS / "phoe-harness"),
        "--model",
        "cx",
        "--cx-asic",
        ASIC,
        "--stop-on-bad",
        "--stop-on-fault",
        "--no-instruction-tail",
    ]


def prepare(work: Path, boot1: Path, flash: Path, stock: Path) -> None:
    """Stop before the original OS changes the CX boot record or devices."""
    stock.mkdir(mode=0o700)
    cmd = [
        *model(work),
        "--boot1",
        str(boot1.resolve()),
        "--flash",
        str(flash.resolve()),
        "--entry",
        "0",
        "--stop-pc",
        hex(BASE),
        "--max-wall-seconds",
        "920",
        "--max-instructions",
        "3200000000",
        "--dump",
        hex(RECORD),
        "0x200",
        str(stock / "record"),
        "--summary",
        str(stock / "stock.json"),
        "--snapshot-out",
        str(stock / "stock.snp"),
    ]
    with (stock / "log").open("wb") as f:
        subprocess.run(cmd, stdout=f, stderr=f, check=True)
    validate(stock)


def validate(stock: Path) -> None:
    result = json.loads((stock / "stock.json").read_bytes())
    if (
        result["model"],
        result["product"],
        result["ram_mib"],
        result["stop_reason"],
        result["pc"],
    ) != ("cx", 0x100, 64, "stop-pc", BASE):
        raise ValueError("expected a first-generation CX at its stock OS entry")


def handoff(work: Path, stock: Path, out: Path) -> list[str]:
    """Copy data from the same snapshot as its pointers, before reusing RAM."""
    validate(stock)
    snapshot = ["--snapshot-in", str(stock / "stock.snp")]
    data = bytearray((stock / "record").read_bytes())
    if len(data) != 512:
        raise ValueError("truncated stock boot record")
    ram = []
    # The original pointer targets are in the future guest heap. The running
    # 4.5 OS can reuse those locations. Keep the loader's actual bytes.
    for i, offset in enumerate((8, 0x54)):
        ptr = struct.unpack_from("<I", data, offset)[0]
        if not ptr:
            continue
        if not BASE <= ptr <= BASE + (64 << 20) - 270:
            raise ValueError("boot record points outside stock memory")
        path = out / f"stock-{i}.bin"
        subprocess.run(
            [
                *model(work),
                *snapshot,
                "--max-instructions",
                "1",
                "--summary",
                str(out / f"read-{i}.json"),
                "--dump",
                hex(ptr),
                "270",
                str(path),
            ],
            check=True,
        )
        if path.stat().st_size != 270:
            raise ValueError("short boot record block")
        dest = STOCK_DATA + i * 0x110
        struct.pack_into("<I", data, offset, dest)
        ram += ["--load", hex(dest), str(path)]
    record = out / "boot-record.bin"
    record.write_bytes(data)
    cmd = command(work, out)
    cmd[cmd.index("--model") + 1] = "cx"
    return [
        *cmd,
        "--cx-asic",
        ASIC,
        "--stop-on-bad",
        *snapshot,
        "--payload",
        str(work / "entry.bin"),
        "--load",
        hex(RECORD),
        str(record),
        *ram,
        *providers(work, out),
        *display(work, out),
    ]


def main() -> int:
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    prep = commands.add_parser("prepare")
    run = commands.add_parser("run")
    for name in ("work", "boot1", "flash", "stock"):
        prep.add_argument(name, type=Path)
    for name in ("work", "gate", "stock", "live", "seed", "out"):
        run.add_argument(name, type=Path)
    action = run.add_mutually_exclusive_group()
    action.add_argument("--calculate", action="store_true")
    action.add_argument(
        "--menu", action="store_true", help="Exercise the explicit return and stop after release"
    )
    action.add_argument(
        "--return-stock",
        action="store_true",
        help="Select Settings and request the original OS after clean storage release",
    )
    a = parser.parse_args()
    if a.action == "prepare":
        prepare(a.work.resolve(), a.boot1, a.flash, a.stock.resolve())
        print("Reached the original first-generation CX OS entry")
        return 0
    work = a.work.resolve()
    out = a.out.resolve()
    out.mkdir(mode=0o700)
    return run_model(
        work,
        a.gate.resolve(),
        a.live.resolve(),
        a.seed.resolve(),
        out,
        handoff(work, a.stock.resolve(), out),
        calculate=a.calculate,
        menu=a.menu,
        return_stock=a.return_stock,
    )


if __name__ == "__main__":
    raise SystemExit(main())
