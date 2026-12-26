"""Prepare the native close component and attach its stream-close observer."""

import json
import struct
from pathlib import Path

from build_cx_close import BASE as CLOSE_BASE
from build_cx_close import build, symbols

from cx_guest.boot import BASE, branch

CLOSE_STREAM = 0x100AE0F0
SETTINGS = 0x109D9B0C


def validate_settings(work: Path) -> None:
    with (work / "entry.bin").open("rb") as f:
        f.seek(SETTINGS - BASE)
        if f.read(8) != struct.pack("<II", 0xE92D4FF0, 0xE24DD00C):
            raise ValueError("unexpected Settings prologue")


def validate_stream(work: Path) -> None:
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


def storage_close(
    work: Path,
    gate: Path,
    out: Path,
    *,
    menu: bool = False,
    restart: bool = False,
    nest: bool = False,
) -> list[str]:
    """Retain the native logger's flush, close and closed flag. Do not initiate shutdown."""
    validate_stream(work)
    folder = out / "close"
    build(gate, folder, menu=menu, restart=restart, nest=nest)
    exports = symbols(folder / "close.elf")
    callback = exports["pnlog_cx64_close_stream"][0]
    record, size = exports["pnlog_cx64_closes"]
    args = [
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
    if menu:
        validate_settings(work)
        args += [
            "--set32",
            hex(SETTINGS),
            hex(branch(SETTINGS, exports["pnret_cx64_settings"][0])),
            "--stop-pc",
            hex(exports["pn_cx_close_complete"][0]),
        ]
        if restart:
            for name in (
                "pn_cx_menu_detach",
                "pnret_cx64_native_restart",
                "pnret_cx64_outer_failed",
            ):
                args += ["--watch-pc", hex(exports[name][0])]
            args += ["--watch-pc", "0x10338054"]
            return args
        for filename, name in (
            ("inner", "pnret_cx64_inner_receipt"),
            ("outer", "pnret_cx64_outer_receipt"),
        ):
            address, size = exports[name]
            args += ["--dump", hex(address), str(size), str(out / (filename + ".bin"))]
    return args


def verify_menu(out: Path) -> None:
    """Inspect the terminal storage status. A fault or reboot is not a normal close."""
    result = json.loads((out / "result.json").read_bytes())
    exports = json.loads((out / "close/close.json").read_bytes())["exports"]
    if (
        result["stop_reason"] != "stop-pc"
        or result["pc"] != exports["pn_cx_close_complete"]
        or result["machine_resets"]
        or result["unsupported_accesses"]
    ):
        raise RuntimeError("Settings did not reach the final storage result")
    inner = struct.unpack_from("<6I3i", (out / "inner.bin").read_bytes())
    outer = struct.unpack("<6I2i9I3i", (out / "outer.bin").read_bytes())
    if (
        result["registers"][0]
        or inner[1] != 6
        or any(inner[6:])
        or outer[1] != 3
        or outer[2] != inner[2]
        or any(outer[6:8])
        or outer[8] != 4
        or outer[13] != 127
        or outer[14]
        or (out / "log-close.bin").read_bytes() != struct.pack("<4i", 1, 0, 0, 0)
    ):
        raise RuntimeError(
            f"Settings close failed: stage {inner[1]:#x}/{outer[1]:#x}, inner {inner[7]}, outer {outer[6]}"
        )
    print("Settings detached the guest and released the same-CPU 4.5 resident")


def verify_stock_return(out: Path) -> None:
    """Distinguish an explicit Settings return from an unrelated automatic reset."""
    result = json.loads((out / "result.json").read_bytes())
    exported = symbols(out / "close/close.elf")
    hits = {item["pc"]: item["hits"] for item in result["pc_watches"]}
    # The original loader clears guest RAM on a reset. Inspect only the
    # observed branch counts and the subsequent stock startup here.
    guest, _, stock = (out / "console.txt").read_bytes().rpartition(b"Boot Loader Stage 2")
    booted = stock.partition(b"TI-nSpire OS")[2]
    if (
        result["stop_reason"] != "guest-time-limit"
        or result["machine_resets"] != 1
        or result["unsupported_accesses"]
        or hits.get(exported["pn_cx_menu_detach"][0]) != 1
        or hits.get(exported["pnret_cx64_native_restart"][0]) != 1
        or hits.get(exported["pnret_cx64_outer_failed"][0]) != 0
        # Unlike the linked callbacks, this address can also be executed
        # after the reset by the original OS. PC counts span both images.
        or not hits.get(0x10338054)
        or b"Resetting due to watchdog timeout" not in guest
        or b"File system ready." not in booted
    ):
        raise RuntimeError("the explicit return did not reach the original CX filesystem")
    print("Settings released both storage layers and the original CX OS mounted its filesystem")
