"""Run a single CX ARM926 with a stock storage resident on a private NAND overlay."""

import argparse
import json
import os
import struct
import subprocess
from pathlib import Path

from cx_guest.adc import adc
from cx_guest.backlight import backlight
from cx_guest.board_flags import flags
from cx_guest.board_io import board_io
from cx_guest.boot import BASE, HEADLESS, branch, calculate_keys, capacity, modules
from cx_guest.bootdata import bootdata
from cx_guest.close import storage_close, verify_menu, verify_stock_return
from cx_guest.critical import critical
from cx_guest.early import SOURCE, assemble, cx_command
from cx_guest.irq_delay import irq_delay
from cx_guest.log_request import log_request
from cx_guest.otg import usb
from cx_guest.power import power
from cx_guest.return_menu import menu_keys

RECORD = 0xA4012EB0
STOCK_DATA = 0x116C0000
TIMER = 0x1153F280
CREATE = 0x103A7B24


def inherited(work: Path, out: Path, snapshot: Path, live: Path) -> list[str]:
    """Keep the CX boot record, relocating only pointers into reused stock RAM."""
    record = out / "boot-record.bin"
    cmd = [
        str(work / "firebird" / HEADLESS / "phoe-harness"),
        "--model",
        "cx",
        "--cx-asic",
        "0x10000101",
        "--snapshot-in",
        str(snapshot),
        "--max-instructions",
        "1",
        "--no-instruction-tail",
        "--summary",
        str(out / "context.json"),
        "--dump",
        hex(RECORD),
        "0x200",
        str(record),
    ]
    with (out / "context.txt").open("w") as log:
        subprocess.run(cmd, stdout=log, stderr=log, check=True)
    data = bytearray(record.read_bytes())
    args = ["--load", hex(RECORD), str(record)]
    with live.open("rb") as ram:
        for n, index in enumerate((8, 0x54)):
            offset = struct.unpack_from("<I", data, index)[0]
            if offset == 0:
                continue
            if not BASE <= offset <= 0x14000000 - 270:
                raise ValueError("invalid stock boot record pointer")
            ram.seek(offset - BASE)
            block = ram.read(270)
            if len(block) != 270:
                raise ValueError("truncated stock record")
            dest = STOCK_DATA + n * 0x110
            path = out / f"stock-{n}.bin"
            path.write_bytes(block)
            struct.pack_into("<I", data, index, dest)
            args += ["--load", hex(dest), str(path)]
    record.write_bytes(data)
    return args


def timers(work: Path, out: Path) -> list[str]:
    with (work / "entry.bin").open("rb") as f:
        f.seek(CREATE - BASE)
        if f.read(4) != struct.pack("<I", 0xE92D41F0):
            raise ValueError("unexpected timer constructor")
    code = assemble(out, SOURCE / "pn_cx_timer.S", TIMER, 128, "pn_cx_timer_create")
    return [
        "--load",
        hex(TIMER),
        str(code),
        "--set32",
        hex(CREATE),
        hex(branch(CREATE, TIMER)),
    ]


def run(
    work: Path,
    gate: Path,
    boot1: Path,
    snapshot: Path,
    live: Path,
    seed: Path,
    flash: Path,
    out: Path,
    *,
    calculate: bool = False,
) -> int:
    out.mkdir(mode=0o700)
    start = [
        *cx_command(work, out),
        *inherited(work, out, snapshot, live),
        "--boot1",
        str(boot1),
        "--flash",
        str(flash),
    ]
    return run_model(work, gate, live, seed, out, start, calculate=calculate)


def peripherals(
    work: Path,
    live: Path,
    gate: Path,
    out: Path,
    *,
    menu: bool = False,
    return_stock: bool = False,
    nest: bool = False,
) -> list[str]:
    """Keep the same first-generation drivers for both storage transports."""
    return [
        *usb(work, out),
        *adc(work, out, live),
        *(power(work, out, live) if nest else []),
        *(critical(work, out, gate) if nest else []),
        *timers(work, out),
        *log_request(work, out),
        *irq_delay(work, out),
        *backlight(work, out, live),
        *board_io(work, out),
        *flags(work, out),
        *bootdata(work, out),
        *storage_close(work, gate, out, menu=menu or return_stock, restart=return_stock, nest=nest),
    ]


def run_model(
    work: Path,
    gate: Path,
    live: Path,
    seed: Path,
    out: Path,
    start: list[str],
    *,
    calculate: bool,
    menu: bool = False,
    return_stock: bool = False,
) -> int:
    args, _ = modules(work, out, capacity(seed), gate=gate)
    cmd = [
        *start,
        *args,
        *peripherals(work, live, gate, out, menu=menu, return_stock=return_stock),
        "--load",
        "0x11540000",
        str(gate / "resident.bin"),
        "--max-instructions",
        "30000000000",
        "--max-guest-us",
        "56000000",
        "--max-wall-seconds",
        "1100",
    ]
    for t in (4, 7, 10, 12, 14, 16, 18, 20, 22, 24, 26, 28, 32, 40, 50, 55):
        cmd += ["--frame-at-us", str(t * 1000000)]
    if menu or return_stock:
        cmd += menu_keys(10800000, interval_us=1000000)
        for t in (11320000, 12320000):
            cmd += ["--frame-at-us", str(t)]
    elif calculate:
        cmd += calculate_keys()
    cmd += ["--dump", "0x1153ff00", "0x100", str(out / "adc-state.bin")]
    cmd += [
        "--dump",
        "0x11538000",
        "0x4000",
        str(out / "enddisk.bin"),
        "--dump",
        "0x11540000",
        "0x150000",
        str(out / "endcap.bin"),
    ]
    with (out / "console.txt").open("w") as log:
        ret = subprocess.run(
            cmd,
            check=False,
            stdout=log,
            stderr=log,
            env=dict(
                os.environ,
                PN_NAND_AUDIT=str(out / "audit"),
                PN_NAND_DELTA=str(out / "changes"),
            ),
        )
    result = json.loads((out / "result.json").read_bytes())
    print(
        result["stop_reason"],
        hex(result["pc"]),
        result["instructions"],
        result["unsupported_accesses"],
        result["machine_resets"],
    )
    if return_stock:
        verify_stock_return(out)
        return ret.returncode
    if menu:
        verify_menu(out)
        return ret.returncode
    if (
        result["stop_reason"] != "guest-time-limit"
        or result["unsupported_accesses"]
        or result["machine_resets"]
    ):
        return 1
    return ret.returncode


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("work", "gate", "boot1", "snapshot", "live", "seed", "flash", "out"):
        parser.add_argument(name, type=lambda x: Path(x).resolve())
    parser.add_argument("--calculate", action="store_true")
    raise SystemExit(run(**vars(parser.parse_args())))
