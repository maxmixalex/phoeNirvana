"""Read the generated disks using the project ARM REL fixture, on copies only."""

import argparse
from pathlib import Path

from cx_guest.package import Package
from cx_guest.volume import Volume
from grow_disk import SIZES


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("update", "fixture", "adapter", "family"):
        parser.add_argument(name, type=Path)
    parser.add_argument("--extract", type=Path, help="16 MiB raw volume read by the CX resident")
    a = parser.parse_args()
    files = {**Package(a.update).resources(), "phoe-log.bin": b"\xff" * (2 << 20)}
    v = Volume(a.fixture.read_bytes(), a.adapter.read_bytes())
    sizes = {k: len(data) for k, data in files.items()}
    for mib in SIZES:
        d = (a.family / f"{mib}.pnsc").read_bytes()[22528:]
        if mib == 16 and a.extract:
            extracted = a.extract.read_bytes()
            if d != extracted:
                raise ValueError("resident extraction mismatch")
            d = extracted
        if v.run(sizes, d) != files:
            raise ValueError(f"bad files on {mib} MiB")
        if mib in (16, 80):
            test = {"scratch.dat": bytes(range(256)) * 1024}
            edited = v.run(test, d, write=True)
            if v.run({**sizes, "scratch.dat": 256 << 10}, edited) != {**files, **test}:
                raise ValueError(f"bad file after remount on {mib} MiB")
            print(f"{mib} MiB: 256 KiB new file survived close and remount", flush=True)
        print(f"{mib} MiB: three original files identical", flush=True)


if __name__ == "__main__":
    main()
