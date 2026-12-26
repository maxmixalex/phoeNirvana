"""Assemble the private CX inactive RAM image for the desktop transition."""

import argparse
import os
import struct
from pathlib import Path

from cx_guest.adc import SIZE, STATE
from cx_guest.backlight import PANEL
from cx_guest.boot import BASE, capacity, modules
from cx_guest.display import display
from cx_guest.early import providers
from cx_guest.native import RECORD, STOCK_DATA, peripherals
from cx_guest.nest import nest
from cx_guest.splash import splash
from cx_guest.stock_entry import handoff

LIMIT = 0x11700000


def assemble_image(
    work: Path,
    gate: Path,
    stock: Path,
    live: Path,
    seed: Path,
    out: Path,
    *,
    device: bool = False,
    font: Path | None = None,
) -> None:
    out.mkdir(mode=0o700)
    if device:
        # Never import a boot record or loader context into a portable file.
        args = [
            "--payload",
            str(work / "entry.bin"),
            *providers(work, out),
            *display(work, out),
        ]
    else:
        args = handoff(work, stock, out)
    payload = args.index("--payload")
    if args[payload + 1] != str(work / "entry.bin"):
        raise ValueError("unexpected OS entry path")
    disk, _ = modules(work, out, capacity(seed), gate=gate)
    steps = iter(
        args[payload + 2 :]
        + disk
        + peripherals(work, live, gate, out, return_stock=True, nest=device)
        + (nest(work, out, gate, out / "close") if device else [])
        + splash(out, gate, font)
        + ["--load", "0x11540000", str(gate / "resident.bin")]
    )
    image = bytearray(LIMIT - BASE)

    def copy(address: int, data: bytes) -> None:
        offset = address - BASE
        if not (offset >= 0 and data and offset + len(data) <= len(image)):
            raise ValueError(f"outside guest staging RAM: {address:#x}")
        image[offset : offset + len(data)] = data

    copy(BASE, (work / "entry.bin").read_bytes())
    words = []
    for flag in steps:
        if flag == "--dump":
            next(steps)
            next(steps)
            next(steps)
            continue
        if flag in ("--stop-pc", "--watch-pc"):
            next(steps)
            continue
        address = int(next(steps), 0)
        item = next(steps)
        if flag == "--load":
            if address == RECORD and Path(item) == out / "boot-record.bin":
                continue
            copy(address, Path(item).read_bytes())
        elif flag == "--set32":
            words.append((address, struct.pack("<I", int(item, 0))))
        else:
            raise ValueError(f"unsupported guest setup step {flag}")
    for address, word in words:
        copy(address, word)
    if device:
        # The launcher populates these from its own 4.5 session before detach.
        # Avoid carrying even model calibration in a device file.
        for address, length in ((STOCK_DATA, 0x220), (PANEL, 32), (STATE, SIZE)):
            copy(address, bytes(length))
    (out / ("guest.tns" if device else "guest.bin")).write_bytes(image)


if __name__ == "__main__":
    os.umask(0o077)
    cli = argparse.ArgumentParser(description=__doc__)
    for arg in ("work", "gate", "stock", "live", "seed", "out"):
        cli.add_argument(arg, type=lambda x: Path(x).resolve())
    cli.add_argument(
        "--device", action="store_true", help="use live startup data from the launcher"
    )
    cli.add_argument("--font", type=Path)
    assemble_image(**vars(cli.parse_args()))
