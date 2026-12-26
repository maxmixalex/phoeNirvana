"""Attach a CX II 6.4 model to a CX 4.5 resident over a synchronous local pipe."""

import argparse
import json
import os
import random
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from cx_stream import Resident

from cx_guest.boot import calculate_keys, capacity, command, modules, run, summary
from cx_guest.transport import execute


def compare(
    work: Path, harness: Path, cap: Path, flash: Path, seed: Path, pair: str, out: Path
) -> None:
    """Use the same 4.5 NAND image as the CX trial, with CX II peripherals."""
    out.mkdir(mode=0o700)
    guest = out / "guest"
    guest.mkdir()
    sectors = capacity(seed)
    service = Resident(harness, cap, flash, seed, out / "resident", pair)
    try:
        if sectors != service.sectors:
            raise ValueError("different logical drive size")
        args, entry = modules(work, guest, sectors)
        cmd = [
            *command(work, guest),
            "--snapshot-in",
            str(work / "entry.snp"),
            *args,
            "--max-guest-us",
            "60000000",
            "--max-instructions",
            "12000000000",
            "--stop-on-bad",
            *calculate_keys(),
        ]
        for t in (13, 17, 19, 20, 21, 23, 25, 28, 35, 48, 59):
            cmd += ["--frame-at-us", str(1000000 * t)]
        stats = execute(cmd, guest, entry, service, sectors)
        service.shutdown()
        result = summary(guest, "guest-time-limit")
        if result["machine_resets"] or result["unsupported_accesses"]:
            raise RuntimeError("unexpected reset or unsupported hardware access")
        print("Review the Scratchpad result in", guest / "frame.ppm", stats)
    finally:
        service.abort()


def demo(
    work: Path, harness: Path, cap: Path, flash: Path, seed: Path, pair: str, out: Path
) -> None:
    sectors = capacity(seed)
    out.mkdir(mode=0o700)
    sample = out / "sample.tns"
    sample.write_bytes(random.Random(35).randbytes(256 * 1024))
    for action in ("setup", "send", "get"):
        print("Starting stock service for", action, flush=True)
        folder = out / (action + "-cx")
        resident = Resident(harness, cap, flash, seed, folder, pair)
        try:
            if resident.sectors != sectors:
                raise RuntimeError("different logical drive size")
            start = resident.generation
            run(work, out / action, resident, sectors, action, sample)
            end = resident.shutdown()
            stats = {
                "before": start,
                "after": end,
                "service": resident.stats,
                "physical": resident.physical,
            }
            print(action, stats, flush=True)
            (folder / "io.json").write_text(json.dumps(stats) + "\n")
            if action != "get":
                flash = resident.updated_image()
        finally:
            resident.abort()
    print("OK: 262144 bytes via two ARM models, fresh instances and a cold NAND copy")


if __name__ == "__main__":
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("work", "harness", "cap", "flash", "seed", "out"):
        parser.add_argument(arg, type=Path)
    parser.add_argument("--instance", required=True)
    parser.add_argument(
        "--calculate",
        action="store_true",
        help="Run the paired calculator on an initialized flash copy",
    )
    args = parser.parse_args()
    action = compare if args.calculate else demo
    action(
        args.work.resolve(), args.harness, args.cap, args.flash, args.seed, args.instance, args.out
    )
