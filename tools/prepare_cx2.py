"""Create a local Firebird CX II installer flash. The initial flash contains no installed OS."""

import argparse
import os
import shlex
import struct
import subprocess
import tempfile
from pathlib import Path

from cx_guest.package import Package

PAGE = 2048
RAW_PAGE = PAGE + 64
BLOCK = 64 * PAGE
RAW_BLOCK = 64 * RAW_PAGE
BLOCKS = 1024


def model_header() -> bytes:
    """Minimal anonymous FieldParser geometry, with no factory identity data."""
    fields = b"\x51\x02\x00\x1d\x54\x04\x00\x00\x00\x00"
    return b"\x50\x0f" + struct.pack(">I", len(fields)) + fields


def _field(data: bytes, pos: int, limit: int) -> tuple[int, int, int]:
    """Decode a big-endian Firebird FieldParser tag and its bounded data span."""
    if pos + 2 > limit:
        raise ValueError("short CX II manufacturing field")
    tag = int.from_bytes(data[pos : pos + 2], "big")
    pos += 2
    size = tag & 15
    if size >= 13:
        count = 1 << (size - 13)
        if pos + count > limit:
            raise ValueError("short CX II field length")
        size = int.from_bytes(data[pos : pos + count], "big")
        pos += count
    if pos + size > limit:
        raise ValueError("CX II manufacturing field extends beyond its container")
    return tag & 0xFFF0, pos, pos + size


def _check_model(block: bytes) -> None:
    """Check the two model inputs Firebird looks up on page zero."""
    tag, pos, end = _field(block, 0, len(block))
    if tag != 0x5000:
        raise ValueError("expected a CX II manufacturing area")
    end = min(end, PAGE)
    product = hardware = False
    while pos < end:
        tag, start, pos = _field(block, pos, end)
        if tag == 0x5100:
            if product or block[start:pos] != b"\x00\x1d":
                raise ValueError("expected one CX II non-CAS product field (0x1D)")
            product = True
        elif tag == 0x5400:
            if hardware or pos - start != 4:
                raise ValueError("expected one 4-byte hardware flags field")
            hardware = True
        if product and hardware:
            return
    raise ValueError("missing CX II product or hardware flags on the first page")


def read_manuf(source: Path, *, whole: bool = False) -> bytes:
    """Read only block zero of a local dump. Ignore spare bytes and all other blocks."""
    with source.open("rb") as src:
        size = os.fstat(src.fileno()).st_size
        if whole and size not in (BLOCK * BLOCKS, RAW_BLOCK * BLOCKS):
            raise ValueError("--nand expects a 128 or 132 MiB CX II NAND image")
        if size in (BLOCK, BLOCK * BLOCKS):
            block = src.read(BLOCK)
        elif size in (RAW_BLOCK, RAW_BLOCK * BLOCKS):
            raw = src.read(RAW_BLOCK)
            if len(raw) != RAW_BLOCK:
                raise ValueError("short raw CX II manufacturing block")
            block = b"".join(raw[i : i + PAGE] for i in range(0, RAW_BLOCK, RAW_PAGE))
        else:
            raise ValueError("expected a 128/132 KiB CX II block or 128/132 MiB NAND image")
    if len(block) != BLOCK:
        raise ValueError("short CX II manufacturing block")
    _check_model(block)
    return block


def create(
    harness: Path,
    package: Package,
    output: Path,
    manuf: Path | None = None,
    *,
    nand: Path | None = None,
) -> None:
    if os.path.lexists(output):
        raise FileExistsError(output)
    if manuf and nand:
        raise ValueError("choose one manufacturing area or NAND image")
    with tempfile.TemporaryDirectory(dir=output.parent) as folder:
        base = Path(folder)
        flash = base / "install.img"
        source = manuf or nand
        manuf = base / "manuf.img"
        manuf.write_bytes(read_manuf(source, whole=nand is not None) if source else model_header())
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
        if flash.stat().st_size != BLOCKS * RAW_BLOCK:
            raise ValueError("unexpected flash size")
        with flash.open("rb") as src:
            for block, part in ((0, manuf), (1, boot), (11, setup)):
                src.seek(block * RAW_BLOCK)
                with part.open("rb") as raw:
                    while data := raw.read(PAGE):
                        if src.read(RAW_PAGE)[: len(data)] != data:
                            raise ValueError(f"partition mismatch at block {block}")
        flash.chmod(0o600)
        os.link(flash, output)


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--harness", type=Path, required=True)
    inputs = p.add_mutually_exclusive_group()
    inputs.add_argument(
        "--manuf", type=Path, help="local non-CAS CX II Manuf block or NAND, with or without OOB"
    )
    inputs.add_argument(
        "--nand", type=Path, help="local non-CAS CX II NAND (128/132 MiB), only block 0 is read"
    )
    p.add_argument("--boot1", type=Path, help="local CX II ROM for an original boot")
    p.add_argument("update", type=Path)
    p.add_argument("output", type=Path)
    args = p.parse_args()
    if args.boot1 and (not (args.manuf or args.nand) or not args.boot1.is_file()):
        p.error("original boot requires CX II ROM and matching CX II manufacturing data")
    try:
        create(args.harness, Package(args.update), args.output, args.manuf, nand=args.nand)
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        p.error(str(exc))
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
    elif not args.manuf and not args.nand:
        print("Model geometry only. No ROM, no factory identity, no installed OS.")


if __name__ == "__main__":
    main()
