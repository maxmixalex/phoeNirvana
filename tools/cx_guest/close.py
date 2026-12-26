"""Prepare the native close component and attach its stream-close observer."""

import struct
from pathlib import Path

from build_cx_close import BASE as CLOSE_BASE
from build_cx_close import build, symbols

from cx_guest.boot import BASE, branch

CLOSE_STREAM = 0x100AE0F0


def storage_close(work: Path, gate: Path, out: Path) -> list[str]:
    """Retain the native logger's flush, close and closed flag. Do not initiate shutdown."""
    with (work / "entry.bin").open("rb") as f:
        f.seek(CLOSE_STREAM - BASE)
        native = f.read(60)
    for offset, word in (
        (0, 0xE92D4038),
        (8, 0xE5943020),
        (0x1C, branch(CLOSE_STREAM + 0x1C, 0x10423150, True)),
        (0x24, branch(CLOSE_STREAM + 0x24, 0x1042301C, True)),
        (0x2C, 0xE5840020),
        (0x34, 0x1136CE50),
        (0x38, 0x113EFC8C),
    ):
        if native[offset : offset + 4] != struct.pack("<I", word):
            raise ValueError("unexpected guest log close routine")
    folder = out / "close"
    build(gate, folder)
    exports = symbols(folder / "close.elf")
    callback = exports["pnlog_cx64_close_stream"][0]
    record, size = exports["pnlog_cx64_closes"]
    return [
        "--load",
        hex(CLOSE_BASE),
        str(folder / "close.bin"),
        "--set32",
        hex(CLOSE_STREAM),
        hex(branch(CLOSE_STREAM, callback)),
        "--dump",
        hex(record),
        str(size),
        str(out / "log-close.bin"),
    ]
