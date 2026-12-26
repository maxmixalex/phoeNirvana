"""Attach a CX II 6.4 model to a CX 4.5 resident over a synchronous local pipe."""

import argparse
import json
import os
import random
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from cx_stream import Resident

from cx_guest.boot import capacity, run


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
    args = parser.parse_args()
    demo(
        args.work.resolve(), args.harness, args.cap, args.flash, args.seed, args.instance, args.out
    )
