"""Prepare a Firebird CX II installer, or boot a matching installed NAND without changing it."""

import argparse
import json
import os
import shlex
import struct
import subprocess
import tempfile
from pathlib import Path

from cx_guest.package import Update
from guest_ndless import R2023

PAGE = 2048
RAW_PAGE = PAGE + 64
BLOCK = 64 * PAGE
RAW_BLOCK = 64 * RAW_PAGE
BLOCKS = 1024


def model_header(*, language: str = "en", captivate: bool = False, exact: bool = False) -> bytes:
    """Numeric or exact-arithmetic board data for the simulator, without identity material.

    Reproduce the scalar layout of the CX II family. Exclude executable
    records, per-unit data and credentials. Boot ROM can request provisioning.
    """
    if len(language) != 2 or not language.isascii() or not language.isalpha():
        raise ValueError("expected a two-letter language code")
    fields = bytearray()

    def add(tag: int, data: bytes) -> None:
        fields.extend(struct.pack(">HB", tag | 13, len(data)))
        fields.extend(data)

    add(0x5100, struct.pack(">H", 0x1E if exact else 0x1D))
    add(0x5200, struct.pack(">H", 2))
    add(0x5300, language.lower().encode("ascii") + b"\0")
    add(0x5400, struct.pack(">I", int(captivate)))
    # Reference scalar values from the CX II family. No host CX PWM values.
    for tag, value in ((0x5600, 1), (0x5700, 125), (0x5710, 225), (0x5720, 0), (0x5730, 25)):
        add(tag, struct.pack(">I", value))
    return struct.pack(">HI", 0x500F, len(fields)) + fields + b"\xff\xf0"


def model_block(*, language: str = "en", captivate: bool = False, exact: bool = False) -> bytes:
    """Logical block zero, with erased padding and no per-page spare bytes."""
    return model_header(language=language, captivate=captivate, exact=exact).ljust(BLOCK, b"\xff")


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


def _check_model(block: bytes, *, cas: bool, exact: bool) -> None:
    """Check the two model inputs Firebird looks up on page zero."""
    tag, pos, end = _field(block, 0, len(block))
    if tag != 0x5000:
        raise ValueError("expected a CX II manufacturing area")
    if end > PAGE:
        raise ValueError("CX II model fields exceed page zero")
    expected = b"\x00\x1e" if exact else b"\x00\x1c" if cas else b"\x00\x1d"
    product = hardware = False
    while pos < end:
        tag, start, pos = _field(block, pos, end)
        if tag == 0x5100:
            if product or block[start:pos] != expected:
                edition = "Exact" if exact else "CAS" if cas else "non-CAS"
                raise ValueError(f"expected one CX II {edition} product field")
            product = True
        elif tag == 0x5400:
            if hardware or pos - start != 4:
                raise ValueError("expected one 4-byte hardware flags field")
            hardware = True
    if not product or not hardware:
        raise ValueError("missing CX II product or hardware flags on the first page")


def read_manuf(
    source: Path, *, whole: bool = False, cas: bool = False, exact: bool = False
) -> bytes:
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
    if cas and exact:
        raise ValueError("CAS and Exact are different products")
    _check_model(block, cas=cas, exact=exact)
    return block


def create(
    harness: Path,
    package: Update,
    output: Path,
    manuf: Path | None = None,
    *,
    nand: Path | None = None,
    captivate: bool = False,
) -> None:
    if os.path.lexists(output):
        raise FileExistsError(output)
    if manuf and nand:
        raise ValueError("choose one manufacturing area or NAND image")
    if captivate and (manuf or nand):
        raise ValueError("hardware flags already provided by the manufacturing block")
    with tempfile.TemporaryDirectory(dir=output.parent) as folder:
        base = Path(folder)
        flash = base / "install.img"
        source = manuf or nand
        cas = package.model == "cx2-cas"
        exact = package.model == "cx2-t"
        if exact and not source:
            raise ValueError("CX II-T Exact requires a matching local manufacturing area")
        if cas and not source:
            raise ValueError("CX II CAS requires a matching local manufacturing area")
        manuf = base / "manuf.img"
        manuf.write_bytes(
            read_manuf(source, whole=nand is not None, cas=cas, exact=exact)
            if source
            else model_block(captivate=captivate)
        )
        boot = base / "bootloader.img"
        loader = base / "osloader.img"
        loader.write_bytes(package.get(loader.name, 3 * BLOCK))
        setup = base / "installer.img"
        boot.write_bytes(package.get(boot.name, 4 * BLOCK))
        setup.write_bytes(package.get(setup.name, 8 * BLOCK))
        subprocess.run(
            [
                str(harness.resolve()),
                "--model",
                package.model,
                "--create-flash",
                str(flash),
                "--manuf",
                str(manuf),
                "--preload-bootloader",
                str(boot),
                "--preload-osloader",
                str(loader),
                "--preload-os",
                str(setup),
            ],
            check=True,
        )
        if flash.stat().st_size != BLOCKS * RAW_BLOCK:
            raise ValueError("unexpected flash size")
        with flash.open("rb") as src:
            for block, part in ((0, manuf), (1, boot), (8, loader), (11, setup)):
                src.seek(block * RAW_BLOCK)
                with part.open("rb") as raw:
                    while data := raw.read(PAGE):
                        if src.read(RAW_PAGE)[: len(data)] != data:
                            raise ValueError(f"partition mismatch at block {block}")
        flash.chmod(0o600)
        os.link(flash, output)


def check_entry(
    report: dict[str, object], package: Update, output: Path, *, installed: bool = False
) -> None:
    """The USB sender finishes well before the stock installer accepts the OS."""
    if (
        report.get("model") != package.model
        or report.get("product") != int(package.image.product, 16) << 4
        or (not installed and report.get("os_transfer_progress") != 100)
        or report.get("stop_reason") != "stop-pc"
        or report.get("pc") != package.image.base
        or report.get("unsupported_accesses") != 0
    ):
        transfer = (
            "installed NAND" if installed else f"USB progress {report.get('os_transfer_progress')}"
        )
        reason = report.get("stop_reason")
        resets = report.get("machine_resets")
        unsupported = report.get("unsupported_accesses")
        raise ValueError(
            f"stock OS entry not reached ({transfer}, stop {reason}, resets {resets}, "
            f"unimplemented accesses {unsupported})"
        )
    if output.stat().st_size != package.image.declared_bytes:
        raise ValueError("incorrect OS image extent")
    with output.open("rb") as entry:
        prefix = entry.read(36)
    if len(prefix) < 36 or prefix[:32] != struct.pack("<I", 0xE59FF018) * 8:
        raise ValueError("missing CX II exception vectors")
    reset = struct.unpack_from("<I", prefix, 32)[0]
    if reset % 4 or not package.image.base <= reset < package.image.end:
        raise ValueError("reset entry outside the OS image")

    # A pre-installed NAND may contain a different OS than the supplied
    # resource archive. Reuse native SDK release markers where available.
    if installed and package.release in R2023:
        slot = {"cx2": 0, "cx2-t": 1, "cx2-cas": 2}[package.model]
        if reset != R2023[package.release][1][slot]:
            raise ValueError("installed OS entry differs from the selected edition or release")


def capture(
    harness: Path,
    package: Update,
    rom: Path,
    flash: Path,
    output: Path,
    *,
    installed: bool = False,
) -> None:
    """Use the stock boot chain with either the installer or an already installed raw NAND.

    A persistent NAND read is independent of USB. Never send an update to an
    installed image, enable writeback, or publish a partial entry image.
    """
    if os.path.lexists(output):
        raise FileExistsError(output)
    if installed:
        if flash.stat().st_size != RAW_BLOCK * BLOCKS:
            raise ValueError("installed boot needs a raw 132 MiB Firebird NAND with spare bytes")
        read_manuf(flash, whole=True, cas=package.image.cas, exact=package.model == "cx2-t")
    with tempfile.TemporaryDirectory(dir=output.parent) as folder:
        base = Path(folder).resolve()
        ready = base / "ready.snp"
        image = base / "entry.bin"
        report = base / "summary.json"
        incomplete = False

        def run(*args: str) -> dict[str, object]:
            nonlocal incomplete
            cmd = [
                str(harness.resolve()),
                "--model",
                package.model,
                "--no-instruction-tail",
                "--summary",
                str(report),
                *args,
            ]
            report.unlink(missing_ok=True)
            # A stalled device can report faults indefinitely. Keep no raw
            # console log or device identifiers. Surface the upstream ROM
            # warning only on failure, never infer it from the release number.
            with subprocess.Popen(
                cmd,
                cwd=base,
                env={**os.environ, "PN_NAND_READONLY": "1"},
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
            ) as proc:
                assert proc.stdout is not None
                while line := proc.stdout.readline(4096):
                    if b"Incomplete bootrom dump detected" in line:
                        incomplete = True
                if proc.wait():
                    raise ValueError(f"Firebird stopped with status {proc.returncode}")
            summary: dict[str, object] = json.loads(report.read_bytes())
            return summary

        cold = ["--boot1", str(rom.resolve()), "--flash", str(flash.resolve())]
        source = cold
        try:
            if not installed:
                wait = run(
                    *cold,
                    "--max-instructions",
                    "2500000000",
                    "--max-guest-us",
                    "14000000",
                    "--max-wall-seconds",
                    "240",
                    "--stop-on-fault",
                    "--snapshot-out",
                    str(ready),
                )
                if wait.get("stop_reason") != "guest-time-limit" or not ready.is_file():
                    raise ValueError(f"installer stopped before USB ({wait.get('stop_reason')})")
                source = [
                    "--snapshot-in",
                    str(ready),
                    "--send-os",
                    str(package.path.resolve()),
                    "--send-os-after",
                    "1000",
                ]
            observed = run(
                *source,
                "--max-instructions",
                "18000000000",
                "--max-guest-us",
                "340000000",
                "--max-wall-seconds",
                "900",
                *(["--stop-on-fault"] if installed else []),
                "--stop-pc",
                hex(package.image.base),
                "--dump",
                hex(package.image.base),
                hex(package.image.declared_bytes),
                str(image),
            )
            check_entry(observed, package, image, installed=installed)
        except ValueError as exc:
            if incomplete:
                raise ValueError(f"{exc}. Firebird reports an incomplete Boot ROM.") from exc
            raise
        image.chmod(0o600)
        os.link(image, output)


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--harness", type=Path, required=True)
    inputs = p.add_mutually_exclusive_group()
    inputs.add_argument(
        "--manuf", type=Path, help="matching CX II Manuf block or NAND, with or without OOB"
    )
    inputs.add_argument(
        "--nand", type=Path, help="matching CX II NAND (128/132 MiB), only block 0 is read"
    )
    inputs.add_argument(
        "--installed",
        action="store_true",
        help="read an existing 132 MiB NAND instead of creating flash or transferring an update",
    )
    inputs.add_argument("--captivate", action="store_true", help="model a CapTIvate CX II touchpad")
    p.add_argument("--boot1", type=Path, help="local CX II ROM for an original boot")
    p.add_argument(
        "--capture",
        type=Path,
        help="save the original OS entry to this new file, after a stock USB install or installed boot",
    )
    p.add_argument("update", type=Path)
    p.add_argument(
        "flash", type=Path, help="new installer flash, or existing NAND with --installed"
    )
    args = p.parse_args()
    if args.installed and not args.capture:
        p.error("--installed requires --boot1 and --capture")
    if args.capture and (not args.boot1 or not (args.installed or args.manuf or args.nand)):
        p.error("--capture requires --boot1 and a matching --manuf, --nand or --installed")
    if args.capture and (
        os.path.lexists(args.capture) or args.capture.resolve() == args.flash.resolve()
    ):
        p.error("--capture requires a separate new file")
    if args.boot1 and not args.boot1.is_file():
        p.error("expected a local CX II ROM")
    try:
        package = Update(args.update)
        if not args.installed:
            create(
                args.harness,
                package,
                args.flash,
                args.manuf,
                nand=args.nand,
                captivate=args.captivate,
            )
        if args.capture:
            capture(
                args.harness,
                package,
                args.boot1,
                args.flash,
                args.capture,
                installed=args.installed,
            )
            print(f"{package.model} {package.version} original OS entry saved to {args.capture}")
            return
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        p.error(str(exc))
    if not args.manuf and not args.nand:
        print(
            "Synthetic CX II profile. No factory identity. Original ROM may request manufacturing data."
        )
    if args.boot1:
        print(
            shlex.join(
                [
                    str(args.harness.resolve()),
                    "--model",
                    package.model,
                    "--boot1",
                    str(args.boot1.resolve()),
                    "--flash",
                    str(args.flash.resolve()),
                ]
            )
        )


if __name__ == "__main__":
    main()
