#!/usr/bin/env python3
"""Print a Firebird command for a first-generation non-CAS CX.

Use an existing raw NAND as-is, or create a new private image from Boot2 and a
stock .tco. Boot1 remains a separate ROM. The command does not save flash changes.
"""

import argparse
import os
import shlex
import struct
import subprocess
import tempfile
from pathlib import Path

PAGE, RAW_PAGE, CAPACITY = 2048, 2112, 128 << 20
RAW_SIZE = CAPACITY // PAGE * RAW_PAGE


def find_dump(directory: Path, part: str) -> Path | None:
    for suffix in (".img.tns", ".img"):
        path = directory / (part + suffix)
        if path.is_file():
            return path
    return None


def dump(directory: Path, part: str) -> Path:
    path = find_dump(directory, part)
    if path is None:
        raise ValueError(f"missing {part}.img.tns in {directory}")
    return path


def boot_rom(dumps: Path) -> Path:
    boot1 = dump(dumps, "boot1")
    if boot1.stat().st_size != 512 << 10:
        raise ValueError("expected a 512 KiB PolyDumper Boot1 image")
    return boot1


def board_report(dumps: Path) -> bytes:
    board = dumps / "board.tns"
    if not board.is_file():
        return b""
    with board.open("rb") as src:
        data = src.read(193)
    if len(data) != 192 or data[:8] != b"PNBI\1\0\0\0":
        raise ValueError("expected the 192-byte boardinfo report")
    if struct.unpack_from("<I", data, 20)[0]:
        raise ValueError("board.tns does not describe a CX")
    return data


def partitions(header: bytes) -> tuple[int, int, int]:
    if (
        len(header) < 0x844
        or struct.unpack_from("<I", header)[0] != 0x796EB03C
        or struct.unpack_from("<I", header, 0x818)[0] != 0x4C9E5F91
        or struct.unpack_from("<H", header, 0x804)[0] != 0x10
    ):
        raise ValueError("expected a CX non-CAS manufacturing partition")
    diags, start, bootdata, fs = struct.unpack_from("<4I", header, 0x82C)
    if not len(header) <= start < bootdata < diags < fs < CAPACITY or any(
        n % PAGE for n in (start, bootdata, diags, fs)
    ):
        raise ValueError("invalid CX partition layout")
    return start, bootdata, fs


def check_raw(dumps: Path, raw: Path, report: bytes) -> Path:
    """Check the first two physical pages only. Never open the image for writing."""
    if ".partial" in raw.suffixes or not raw.is_file() or raw.stat().st_size != RAW_SIZE:
        raise ValueError("expected a complete 132 MiB raw NAND (65536 pages of 2048+64 bytes)")
    with raw.open("rb") as src:
        pages = src.read(2 * RAW_PAGE)
    header = pages[:PAGE] + pages[RAW_PAGE : RAW_PAGE + PAGE]
    start, _, _ = partitions(header)
    # PNBI omits unit identifiers. Compare just the fields it actually captures.
    if report and header[:4] + header[0x804:0x808] + header[0x818:0x890] != report[56:184]:
        raise ValueError("raw NAND and board.tns describe different hardware")
    manuf = find_dump(dumps, "manuf")
    if manuf:
        with manuf.open("rb") as src:
            if manuf.stat().st_size != start or src.read(len(header)) != header:
                raise ValueError("raw NAND and the supplied manufacturing partition do not match")
    elif not report:
        raise ValueError("supply board.tns or manuf.img.tns alongside Boot1")
    return boot_rom(dumps)


def prepare(
    harness: Path, dumps: Path, tco: Path, output: Path, report: bytes | None = None
) -> Path:
    if os.path.lexists(output):
        raise FileExistsError(f"output already exists: {output}")
    boot1, boot2 = boot_rom(dumps), dump(dumps, "boot2")
    # Prefer the non-identifying board report even if a raw dump is present.
    data = board_report(dumps) if report is None else report
    manuf = None
    if data:
        header = data[56:60] + bytes([255]) * 0x800 + data[60:64] + bytes(16) + data[64:184]
    else:
        manuf = dump(dumps, "manuf")
        with manuf.open("rb") as src:
            header = src.read(0x890)
    start, bootdata, fs = partitions(header)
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
        if not image.is_file() or image.stat().st_size != RAW_SIZE:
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
        help="folder with Boot1 and board.tns or manuf.img.tns (also Boot2 for .tco)",
    )
    parser.add_argument("--raw", type=Path, help="complete 132 MiB NAND including spare bytes")
    parser.add_argument("--cx-asic", type=lambda s: int(s, 0), help="silicon word if no board.tns")
    parser.add_argument("tco", nargs="?", type=Path, help="original CX non-CAS OS package")
    parser.add_argument("output", nargs="?", type=Path, help="new emulator image, e.g. cx.img")
    args = parser.parse_args()
    if args.raw and (args.tco or args.output):
        parser.error("--raw takes no OS or output file")
    if not args.raw and not (args.tco and args.output):
        parser.error("supply --raw IMAGE or both OS.tco and OUTPUT")
    try:
        report = board_report(args.dumps)
        silicon = args.cx_asic
        if report:
            observed = struct.unpack_from("<I", report, 28)[0]
            if silicon is not None and silicon != observed:
                parser.error("--cx-asic conflicts with board.tns")
            silicon = observed
        if silicon is not None and not (0 <= silicon <= 0xFFFFFFFF and silicon & 0xFFFFFF == 0x101):
            parser.error("expected a first-generation CX silicon word")
        if args.raw:
            boot1 = check_raw(args.dumps, args.raw, report)
        else:
            boot1 = prepare(args.harness, args.dumps, args.tco, args.output, report)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        parser.error(str(error))
    command = [str(args.harness.resolve()), "--model", "cx"]
    if silicon is not None:
        command += ["--cx-asic", hex(silicon)]
    flash = args.raw or args.output
    command += ["--boot1", str(boot1.resolve()), "--flash", str(flash.resolve()), "--entry", "0"]
    print(shlex.join(command))


if __name__ == "__main__":
    main()
