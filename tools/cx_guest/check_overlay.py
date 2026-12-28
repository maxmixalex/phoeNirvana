"""Exercise packaged updates over a previously used stock CX GUI snapshot.

The snapshot must already contain the instance, host runtime and PNOS.
Only replace the guest runtime through stock stdio. Use the packaged PRG
with the same simulated Ndless imports as the full-install scenario.
"""

import argparse
import os
import shutil
import tempfile
from pathlib import Path
from zipfile import ZipFile

from test_cx_stage import import_file
from test_cx_stock import instance_option

from cx_guest.check_launcher import check
from cx_guest.model_api import instrument


def replay(args: argparse.Namespace) -> None:
    with ZipFile(args.update) as archive:
        program = archive.read("phoe/launcher.tns")
        guest = archive.read("phoe/runtime/guest.pnrt.tns")
    built = args.release / "launcher"
    body = (built / "launcher.bin").read_bytes()
    if (
        len(body) >= 0x3FFF0
        or program[44:] != body
        or program != (built / "launcher.tns").read_bytes()
    ):
        raise ValueError("Update PRG does not match the linked launcher or model window")
    if guest != (args.release / "files/runtime/guest.pnrt.tns").read_bytes():
        raise ValueError("Stale guest runtime in the update archive")
    launcher, _ = args.instance
    with tempfile.TemporaryDirectory() as tmp:
        scratch = Path(tmp)
        for file in ("launcher.elf", "transfer.h"):
            shutil.copyfile(built / file, scratch / file)
        instrument(scratch, program[44:])
        part = scratch / "guest.pnrt.tns"
        part.write_bytes(guest)
        ready = scratch / "ready.snp"
        import_file(
            args.model, scratch, args.snapshot, part, (launcher, "runtime/guest.pnrt.tns"), ready
        )
        check(
            args.model,
            ready,
            scratch,
            args.out,
            args.instance,
            False,
            args.mib,
            fragmented=args.fragmented,
            nand_read_id=args.nand_read_id,
            resume=True,
        )


def main() -> None:
    os.umask(0o077)
    cli = argparse.ArgumentParser(description=__doc__)
    for name in ("model", "snapshot", "release", "update", "out"):
        cli.add_argument(name, type=lambda s: Path(s).resolve())
    instance_option(cli)
    cli.add_argument("--mib", type=int, choices=range(16, 81, 16), required=True)
    cli.add_argument("--nand-read-id", type=lambda n: int(n, 0))
    cli.add_argument("--fragmented", action="store_true")
    replay(cli.parse_args())


if __name__ == "__main__":
    main()
