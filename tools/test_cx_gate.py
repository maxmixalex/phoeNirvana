"""Exercise one ARM926 with disjoint CX guest and resident MMU views on COW flash."""

import argparse
import json
import os
import struct
import subprocess
import tempfile
from pathlib import Path

from build_cx_gate import PACKED, SHARED, SI3, table
from build_cx_resident import ARM, ROOT, identity
from test_cx_stock import instance_header, instance_option, updated_image

ENTRY, STOP, GUEST = 0x13300000, 0x1330FFF0, 0x13400000
DRIVER = ROOT / "tests/model"


def caller(bundle: Path, work: Path, disk: Path, pair: tuple[str, str]) -> None:
    cap = bundle / "cap"
    uid, sectors = identity(disk)
    selected = uid + struct.pack("<4I", sectors, 22528 + sectors * 2048, 1, 0)
    (work / "selection.h").write_text(
        instance_header(pair)
        + "static const unsigned char selected_disk[32]={"
        + ",".join(map(str, selected))
        + "};\n"
    )
    disk_link = ROOT / "src/boot_storage"
    target = work / "test.elf"
    subprocess.run(
        [
            *ARM,
            "-DPNR_SELECT_DISK",
            f"-DPACKED={PACKED:#x}u",
            f"-I{cap}",
            f"-I{work}",
            f"-I{SI3}",
            f"-I{disk_link}",
            "-include",
            cap / "selected.h",
            f"-Wl,-T,{DRIVER / 'cx_resident.ld'},--just-symbols={bundle / 'disk.elf'}",
            DRIVER / "cx_resident.S",
            DRIVER / "cx_gate.c",
            disk_link / "pn_cx_disk.c",
            "-o",
            target,
        ],
        check=True,
    )
    subprocess.run(["arm-none-eabi-objcopy", "-O", "binary", target, work / "test.bin"], check=True)
    (work / "guest.tbl").write_bytes(table([], test_guest=True))


def exercise(
    harness: Path, bundle: Path, flash: Path, work: Path, expected: bytes, reopen: bool
) -> None:
    # The only write uses the last unused pages of the fresh factory copy.
    # No file output is ever mapped to the input flash or seed.
    driver = (work / "test.bin").read_bytes()
    combined = driver.ljust(0x30000, b"\0") + expected + bytes([int(reopen)])
    (work / "call").write_bytes(combined)
    env = os.environ.copy()
    if not reopen:
        env.update(PN_NAND_AUDIT=str(work / "audit"), PN_NAND_DELTA=str(work / "changes"))
    command: list[str | Path] = [
        harness,
        "--model",
        "cx",
        "--cx-asic",
        "0x10000101",
        "--flash",
        flash,
        "--load",
        hex(SHARED),
        bundle / "disk.bin",
        "--load",
        hex(PACKED),
        bundle / "resident.bin",
        "--load",
        hex(ENTRY),
        work / "call",
        "--load",
        hex(GUEST),
        work / "guest.tbl",
        "--entry",
        hex(ENTRY),
        "--reg",
        "13",
        "0x133fff00",
        "--reg",
        "14",
        hex(STOP),
        "--stop-pc",
        hex(STOP),
        "--stop-on-bad",
        "--stop-on-fault",
        "--max-instructions",
        "500000000",
        "--max-guest-us",
        "20000000",
        "--summary",
        work / "summary",
        "--dump",
        hex(ENTRY + 0x10000),
        "32",
        work / "result",
        "--dump",
        hex(SHARED + 0x3000),
        "40",
        work / "request",
    ]
    subprocess.run(command, env=env, check=True)
    summary = json.loads((work / "summary").read_bytes())
    result = struct.unpack("<8I", (work / "result").read_bytes())
    request = struct.unpack("<10I", (work / "request").read_bytes())
    if (
        summary["stop_reason"] != "stop-pc"
        or summary["pc"] != STOP
        or summary["machine_resets"]
        or summary["unsupported_accesses"]
        or summary["ttbr"] != GUEST
        or summary["control"] & 1 != 1
        or result[:5] != ((100, 5, 8, 0, 1) if reopen else (100, 7, 8, 4, 2))
        or request[2] != 4
        or request[7:] != (result[1], 0, 0)
    ):
        raise RuntimeError(
            f"{summary['stop_reason']} PC={summary['pc']:#x}, TTBR={summary['ttbr']:#x}, result={result}, req={request}"
        )
    print(
        f"{result[1]} MMU round trips, {result[2]} sector reads, {result[3]} writes, {result[4]} syncs",
        flush=True,
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("harness", "bundle", "flash", "seed"):
        parser.add_argument(name, type=Path)
    instance_option(parser)
    args = parser.parse_args()
    with args.seed.open("rb") as seed:
        seed.seek(22528)
        root = seed.read(8192)
        seed.seek(-16384, os.SEEK_END)
        if seed.read(8192) != bytes(8192):
            raise ValueError("test needs a fresh disk with blank tail pages")
    expected = root + bytes((i * 37 + 31) & 255 for i in range(8192))
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        caller(args.bundle, work, args.seed, args.instance)
        exercise(args.harness, args.bundle, args.flash, work, expected, False)
        second = updated_image(work, args.flash)
        exercise(args.harness, args.bundle, second, work, expected, True)
        print("same-CPU resident data survived a fresh model process")


if __name__ == "__main__":
    main()
