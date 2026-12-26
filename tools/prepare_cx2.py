"""Create a local Firebird CX II installer flash. The initial flash contains no installed OS."""

import argparse
import os
import shlex
import struct
import subprocess
import tempfile
from pathlib import Path

from cx_guest.package import Package

BLOCK = 64 * 2048


def model_header() -> bytes:
    """Minimal anonymous FieldParser geometry, with no factory identity data."""
    fields = b"\x51\x02\x00\x1d\x54\x04\x00\x00\x00\x00"
    return b"\x50\x0f" + struct.pack(">I", len(fields)) + fields


def create(harness: Path, package: Package, output: Path, manuf: Path | None = None) -> None:
    if os.path.lexists(output):
        raise FileExistsError(output)
    with tempfile.TemporaryDirectory(dir=output.parent) as folder:
        base = Path(folder)
        flash = base / "install.img"
        if not manuf:
            manuf = base / "model-only.img"
            manuf.write_bytes(model_header())
        if not 16 <= manuf.stat().st_size <= BLOCK:
            raise ValueError("expected logical CX II manufacturing data")
        boot = base / "bootloader.img"
        setup = base / "installer.img"
        boot.write_bytes(package.get(boot.name, 10 * BLOCK))
        setup.write_bytes(package.get(setup.name, 16 * BLOCK))
        subprocess.run(
            [
                str(harness.resolve()),
                "--model",
                "cx2",
                "--create-flash",
                str(flash),
                "--manuf",
                str(manuf),
                "--preload-bootloader",
                str(boot),
                "--preload-os",
                str(setup),
            ],
            check=True,
        )
        if flash.stat().st_size != 65536 * 2112:
            raise ValueError("unexpected flash size")
        with flash.open("rb") as src:
            for block, part in ((0, manuf), (1, boot), (11, setup)):
                src.seek(block * 64 * 2112)
                with part.open("rb") as raw:
                    while data := raw.read(2048):
                        if src.read(2112)[: len(data)] != data:
                            raise ValueError(f"partition mismatch at block {block}")
        flash.chmod(0o600)
        os.link(flash, output)


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--harness", type=Path, required=True)
    p.add_argument(
        "--manuf", type=Path, help="original non-CAS CX II manufacturing area, logical pages"
    )
    p.add_argument("--boot1", type=Path, help="local CX II ROM for an original boot")
    p.add_argument("update", type=Path)
    p.add_argument("output", type=Path)
    args = p.parse_args()
    if args.boot1 and (not args.manuf or not args.boot1.is_file()):
        p.error("original boot requires CX II ROM and matching CX II manufacturing data")
    create(args.harness, Package(args.update), args.output, args.manuf)
    if args.boot1:
        print(
            shlex.join(
                [
                    str(args.harness.resolve()),
                    "--model",
                    "cx2",
                    "--boot1",
                    str(args.boot1.resolve()),
                    "--flash",
                    str(args.output.resolve()),
                ]
            )
        )
    elif not args.manuf:
        print("Model geometry only. No ROM, no factory identity, no installed OS.")


if __name__ == "__main__":
    main()
