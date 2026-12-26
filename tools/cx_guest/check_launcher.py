"""Exercise the private launcher body on a prepared stock GUI snapshot.

See tools/test_cx_stage.py --output to prepare the model's volume and selection record.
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
) -> None:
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
        build / "desktop.bin",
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
        "6000000000",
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
        if result["registers"][0] != 0xFFFFFFFE:
            raise RuntimeError("expected missing sibling to return CX_STAGE_OPEN")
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
    cli.add_argument("--missing", action="store_true", help="exercise recoverable missing sibling")
    cli.add_argument(
        "--mib", type=int, choices=range(16, 81, 16), help="expected model disk capacity"
    )
    check(**vars(cli.parse_args()))
