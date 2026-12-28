"""Exercise the private launcher body on a prepared stock GUI snapshot.

Use tools/test_cx_stage.py --files ... --output ... without a disk for --create.
For an existing record, include --disk in the snapshot preparation instead.
Only the model's public Ndless API adapter differs from the linked Zehn image.
"""

import argparse
import json
import os
import struct
import subprocess
from pathlib import Path

from test_cx_stock import instance_option

APP = 0x13C00000
RETURN = APP + 0x3FFF0
ARGV = APP + 0x40000
ENTRY = 0x10000000


def check(
    harness: Path,
    snapshot: Path,
    build: Path,
    out: Path,
    instance: tuple[str, str],
    missing: bool,
    mib: int | None,
    fragmented: bool = False,
    create: bool = False,
    nand_read_id: int | None = None,
    resume: bool = False,
) -> None:
    if create:
        if missing or mib not in (None, 16):
            raise ValueError("--create exercises the 16 MiB first-boot path")
        mib = 16
    out.mkdir(mode=0o700)
    path = instance[0].removeprefix("A:").replace("\\", "/")
    if missing:
        path = "/documents/absent/launcher.tns"
    (out / "args").write_bytes(struct.pack("<2I", ARGV + 8, 0) + path.encode("ascii") + b"\0")
    stop = RETURN if missing else ENTRY
    cmd: list[str | Path] = [
        harness,
        "--model",
        "cx",
        "--cx-asic",
        "0x10000101",
        "--snapshot-in",
        snapshot,
        "--load",
        hex(APP),
        build / ("desktop-fragmented.bin" if fragmented else "desktop.bin"),
        "--load",
        hex(ARGV),
        out / "args",
        "--entry",
        hex(APP),
        "--reg",
        "0",
        "1",
        "--reg",
        "1",
        hex(ARGV),
        "--reg",
        "14",
        hex(RETURN),
        "--max-instructions",
        "7400000000",
        "--max-guest-us",
        "50000000",
        "--stop-pc",
        hex(stop),
        "--summary",
        out / "result.json",
        "--stop-on-bad",
        "--stop-on-fault",
        "--no-instruction-tail",
    ]
    if nand_read_id is not None:
        cmd.extend(["--nand-read-id", hex(nand_read_id)])
    if resume:
        # Do not depend on auto-boot. A missing OS or record drops the
        # same key into the creation wizard and cannot reach the guest.
        cmd.extend(
            [
                "--frame-dir",
                out,
                "--frame-at-us",
                "980000",
                "--key-at-us",
                "1150000",
                "0",
                "1",
                "1",
                "--key-at-us",
                "1240000",
                "0",
                "1",
                "0",
            ]
        )
    if missing:
        cmd.extend(["--key-at-us", "580000", "6", "7", "1", "--key-at-us", "660000", "6", "7", "0"])
    if create:
        # Select Create, enter "test", confirm name/OS/size. The manager
        # returns to the list without auto-booting after disk creation.
        enter = (0, 1)
        keys = [enter, (1, 5), (4, 1), (1, 6), (1, 5), enter, enter, enter, enter]
        times = [520, 830, 1100, 1350, 1600, 1900, 2200, 2500, 14250]
        cmd.extend(["--key-at-us", "1000", "6", "9", "0"])
        for t, (row, col) in zip(times, keys, strict=True):
            for when, down in ((t, 1), (t + 85, 0)):
                cmd.extend(["--key-at-us", str(when * 1000), str(row), str(col), str(down)])
        cmd.extend(["--frame-dir", out])
        for ms in [470, 760, 1800, 2140, 2440, 3000, 6000, 8000, 10000, 12000, 15000, 18000, 21000]:
            cmd.extend(["--frame-at-us", str(ms * 1000)])
    if not missing:
        cmd.extend(
            [
                "--dump",
                "0x1153ff00",
                "96",
                out / "adc",
                "--dump",
                "0x116c2000",
                "32",
                out / "panel",
                "--snapshot-out",
                out / "entry.snp",
            ]
        )
    slots = ("DISK_COUNT_AT", "GATE_COUNT_AT")
    if mib and not missing:
        settings = {
            k: v
            for line in (build / "transfer.h").read_text().splitlines()
            if len(parts := line.split()) == 3
            for _, k, v in [parts]
            if k in slots
        }
        for k in slots:
            address = ENTRY + int(settings[k].removesuffix("u"), 0)
            cmd.extend(["--dump", hex(address), "4", out / k])
    env = dict(os.environ, PN_NAND_DELTA=str(out / "changes"))
    with (out / "log").open("wb") as log:
        subprocess.run(cmd, env=env, stdout=log, stderr=log, check=True)
    result = json.loads((out / "result.json").read_bytes())
    if (
        result["machine_resets"]
        or result["unsupported_accesses"]
        or (result["pc"], result["stop_reason"]) != (stop, "stop-pc")
    ):
        raise RuntimeError("unexpected desktop transition")
    if missing:
        if result["registers"][0] != 0:
            raise RuntimeError("missing launcher folder must return to the stock GUI")
    elif result["registers"][13] != 0x14000000 or not all(
        any((out / x).read_bytes()) for x in ("adc", "panel")
    ):
        raise RuntimeError("unexpected guest stack or missing peripheral capture")
    if mib and not missing:
        if not all((out / k).read_bytes() == struct.pack("<I", mib * 512) for k in slots):
            raise RuntimeError("stale capacity after binding selected volume")
        print(f"{mib} MiB disk and gate capacity matched")
    print(
        f"{result['instructions']} instructions, PC {stop:#x}, zero resets or unsupported accesses"
    )


if __name__ == "__main__":
    os.umask(0o077)
    cli = argparse.ArgumentParser(description=__doc__)
    for arg in ("harness", "snapshot", "build", "out"):
        cli.add_argument(arg, type=lambda x: Path(x).resolve())
    instance_option(cli)
    cli.add_argument("--create", action="store_true", help="create a new 16 MiB disk in the UI")
    cli.add_argument("--nand-read-id", type=lambda x: int(x, 0), help="NAND READID in bus order")
    cli.add_argument("--fragmented", action="store_true", help="simulate a fragmented heap")
    cli.add_argument("--missing", action="store_true", help="exercise recoverable missing folder")
    cli.add_argument(
        "--mib", type=int, choices=range(16, 81, 16), help="expected model disk capacity"
    )
    check(**vars(cli.parse_args()))
