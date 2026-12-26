"""Check the W35 test document on a cold copy of a first-generation run."""

import argparse
import json
import os
from pathlib import Path

from cx_stream import Resident
from test_cx_stock import updated_image

from cx_guest.boot import capacity, run


def check(
    work: Path,
    harness: Path,
    cap: Path,
    flash: Path,
    seed: Path,
    trial: Path,
    sample: Path,
    out: Path,
    pair: str,
) -> None:
    result = json.loads((trial / "result.json").read_bytes())
    if not result["machine_resets"]:
        raise ValueError("expected a run with a reset")
    out.mkdir(mode=0o700)
    # Apply the recorded NAND changes to a new copy. Never open the input for writing.
    (out / "changes").symlink_to((trial / "changes").resolve(strict=True))
    cold = updated_image(out, flash)
    sectors = capacity(seed)
    service = Resident(harness, cap, cold, seed, out / "resident", pair)
    try:
        if sectors != service.sectors:
            raise ValueError("different logical drive size")
        run(work, out / "guest", service, sectors, "get", sample)
        service.shutdown()
        print("Cold read matched", sample.stat().st_size, "bytes after reset")
    finally:
        service.abort()


if __name__ == "__main__":
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("work", "harness", "cap", "flash", "seed", "trial", "sample", "out"):
        parser.add_argument(arg, type=lambda x: Path(x).resolve())
    parser.add_argument("--instance", required=True, dest="pair")
    check(**vars(parser.parse_args()))
