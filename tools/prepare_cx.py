#!/usr/bin/env python3
"""Build one private CX Firebird NAND from PolyDumper files and a stock .tco.

Boot1 remains a separate ROM. The only output is a new local emulator image.
"""

import argparse
import os
import shlex
import struct
import subprocess
import tempfile
from pathlib import Path

PAGE, RAW_PAGE, CAPACITY = 2048, 2112, 128 << 20


def dump(directory: Path, part: str) -> Path:
    for suffix in (".img.tns", ".img"):
        path = directory / (part + suffix)
        if path.is_file():
            return path
    raise ValueError(f"missing {part}.img.tns in {directory}")


def prepare(harness: Path, dumps: Path, tco: Path, output: Path) -> Path:
    if os.path.lexists(output):
        raise FileExistsError(f"output already exists: {output}")
    boot1, boot2 = (dump(dumps, name) for name in ("boot1", "boot2"))
    if boot1.stat().st_size != 512 << 10:
        raise ValueError("expected a 512 KiB PolyDumper Boot1 image")
    # Prefer the non-identifying board report even if a raw dump is present.
    board = dumps / "board.tns"
    manuf = None
    if board.is_file():
        with board.open("rb") as src:
            data = src.read(193)
        if len(data) != 192 or data[:8] != b"PNBI\1\0\0\0":
            raise ValueError("expected the 192-byte boardinfo report")
        header = data[56:60] + bytes([255]) * 0x800 + data[60:64] + bytes(16) + data[64:184]
    else:
        manuf = dump(dumps, "manuf")
        with manuf.open("rb") as src:
            header = src.read(0x890)
    if len(header) < 0x844 or struct.unpack_from("<H", header, 0x804)[0] != 0x10:
        raise ValueError("expected a CX non-CAS manufacturing partition")
    diags, start, bootdata, fs = struct.unpack_from("<4I", header, 0x82C)
    if not len(header) <= start < bootdata < diags < fs < CAPACITY or any(
        n % PAGE for n in (start, bootdata, diags, fs)
    ):
        raise ValueError("invalid CX partition layout")
    if (manuf and manuf.stat().st_size != start) or boot2.stat().st_size != bootdata - start:
        raise ValueError("incomplete PolyDumper partitions or dumps from different devices")
    if not tco.is_file():
        raise ValueError(f"missing OS file: {tco}")
    with tco.open("rb") as src:
        fields = src.readline(128).split()
    size = tco.stat().st_size
    if (
        len(fields) < 3
        or fields[0] != b"TI-Nspire.tco"
        or int(fields[2]) != size
        or fs + 32 + size > CAPACITY
    ):
        raise ValueError("expected a complete CX non-CAS .tco OS package")

    # Firebird's creator opens with wb. Give it only a fresh private path and
    # link the completed file exclusively, even if an output appeared meanwhile.
    with tempfile.TemporaryDirectory(dir=output.parent) as temp:
        if not manuf:
            manuf = Path(temp) / "model-manuf"
            # Only an emulator input. Leave the unit ID and all credentials erased.
            with manuf.open("xb") as f:
                f.write(header)
                left = start - len(header)
                erased = b"\xff" * 65536
                while left:
                    left -= f.write(erased[:left])
        image = Path(temp) / "cx.img"
        subprocess.run(
            [
                harness.resolve(),
                "--model",
                "cx",
                "--create-flash",
                image,
                "--manuf",
                manuf,
                "--preload-bootloader",
                boot2,
                "--preload-os",
                tco,
            ],
            check=True,
            stdout=subprocess.DEVNULL,
        )
        if not image.is_file() or image.stat().st_size != CAPACITY // PAGE * RAW_PAGE:
            raise ValueError("Firebird did not produce a complete image")
        # Some Firebird builds silently accept an unreadable preload file.
        with image.open("rb") as src, boot2.open("rb") as loader:
            src.seek(RAW_PAGE)
            if src.read(len(header) - PAGE) != header[PAGE:]:
                raise ValueError("Firebird changed the manufacturing data")
            src.seek(start // PAGE * RAW_PAGE)
            if src.read(PAGE) != loader.read(PAGE):
                raise ValueError("Boot2 preload failed")
            src.seek(fs // PAGE * RAW_PAGE)
            marker = src.read(32)
            if (
                not marker.startswith(b"***PRELOAD_IMAGE***")
                or int.from_bytes(marker[28:], "big") != size
            ):
                raise ValueError("OS preload failed")
        image.chmod(0o600)
        os.link(image, output)
    return boot1


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--harness", type=Path, required=True, help="CX-enabled phoe-harness")
    parser.add_argument(
        "dumps",
        type=Path,
        help="folder with boot1.img.tns, boot2.img.tns and board.tns or manuf.img.tns",
    )
    parser.add_argument("tco", type=Path, help="original CX non-CAS OS package")
    parser.add_argument("output", type=Path, help="new emulator image, e.g. cx.img")
    args = parser.parse_args()
    try:
        boot1 = prepare(args.harness, args.dumps, args.tco, args.output)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        parser.error(str(error))
    print(
        "Firebird arguments:",
        shlex.join(["--model", "cx", "--boot1", str(boot1), "--flash", str(args.output)]),
    )


if __name__ == "__main__":
    main()
