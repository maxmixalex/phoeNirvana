"""Compare the two CX families with the same out-of-process 4.5 storage service."""

import argparse
import json
import os
from pathlib import Path

from cx_stream import Resident

from cx_guest.boot import capacity, modules
from cx_guest.native import peripherals
from cx_guest.stock_entry import handoff
from cx_guest.transport import execute


def run(
    work: Path,
    gate: Path,
    stock: Path,
    live: Path,
    seed: Path,
    out: Path,
    harness: Path,
    cap: Path,
    flash: Path,
    pair: str,
) -> int:
    out.mkdir(mode=0o700)
    guest = out / "guest"
    guest.mkdir()
    sectors = capacity(seed)
    # Match the native CX guest's RAM layout, even with no resident on its CPU.
    args, entry = modules(work, guest, sectors, reserve_cx=True)
    cmd = [
        *handoff(work, stock, guest),
        *args,
        *peripherals(work, live, gate, guest),
        "--max-instructions",
        "12000000000",
        "--max-guest-us",
        "36000000",
    ]
    for t in (7, 10, 12, 14, 16, 20, 24, 26, 28, 32, 35):
        cmd += ["--frame-at-us", str(1000000 * t)]
    service = Resident(harness, cap, flash, seed, out / "resident", pair)
    try:
        if sectors != service.sectors:
            raise ValueError("different logical drive size")
        stats = execute(cmd, guest, entry, service, sectors)
        service.shutdown()
        result = json.loads((guest / "result.json").read_bytes())
        print(
            result["stop_reason"], result["machine_resets"], result["unsupported_accesses"], stats
        )
        return int(
            bool(
                result["stop_reason"] != "guest-time-limit"
                or result["machine_resets"]
                or result["unsupported_accesses"]
            )
        )
    finally:
        service.abort()


if __name__ == "__main__":
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("work", "gate", "stock", "live", "seed", "out", "harness", "cap", "flash"):
        parser.add_argument(arg, type=lambda x: Path(x).resolve())
    parser.add_argument("--instance", required=True, dest="pair")
    raise SystemExit(run(**vars(parser.parse_args())))
