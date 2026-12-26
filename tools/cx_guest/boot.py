"""Boot the non-CAS 6.4 filesystem guest in a private CX II model workspace."""

import argparse
import json
import os
import random
import shutil
import struct
import subprocess
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "host")]
from grow_disk import CX_PREFIX, SIZES, check, word
from phoeplatform.guest64_services import omit_os_install

from cx_guest.transport import PAGE, Device, Local, execute

BASE = 0x10000000
CODE = 0x11538000
LOG = CODE + 0x4000
HEADLESS = "headless-usb-pmu-pl022-v2"
BUILD = [
    "arm-none-eabi-gcc",
    "-std=c11",
    "-mcpu=arm926ej-s",
    "-marm",
    "-Os",
    "-ffreestanding",
    "-fno-builtin",
    "-fno-stack-protector",
    "-fno-unwind-tables",
    "-fno-asynchronous-unwind-tables",
    "-DPN_GUEST_CAS=0",
    "-DPN_GUEST_RAM_MIB=64",
    "-Wall",
    "-Wextra",
    "-Werror",
    "-nostdlib",
    "-Wl,-z,max-page-size=4096,--build-id=none",
    "-Isrc/virtual_disk",
]
# Site bindings apply to this guest version only. No serial, hardware revision,
# boot ROM fingerprint or host operating-system version selects these addresses.
SITES = {
    0x1002E9C4: 0xEB013DC6,
    0x1007D548: 0xE92D4010,
    0x1007D5A4: 0xE92D4010,
    0x104A8560: 0xE92D4800,
    0x104A8564: 0xE28DB004,
    0x10429E70: 0x1148EE60,
    0x104DFD7C: 0xE12FFF33,
    0x10495204: 0xE92D4070,
    0x10494C0C: 0xE92D47F0,
}
EMBED = 0x10BCE040
DEFAULT_ZIP = b"E:/embedresources.zip\0"


def build(work: Path) -> Path:
    src = ROOT / "models"
    folder = work / "firebird"
    shutil.copytree(src / "firebird", folder, ignore=shutil.ignore_patterns("*.o", "phoe-harness"))
    home = folder / HEADLESS
    main = home / "main.cpp"
    text = main.read_text()
    anchor = 'extern "C" bool pn_before_instruction(uint32_t pc, uint32_t insn, uint32_t width) {'
    if text.count(anchor) != 1:
        raise ValueError("unknown Firebird frontend")
    shutil.copyfile(src / "profiles/si2-native-disk/disk_rpc.inc", folder / "disk_rpc.inc")
    main.write_text(
        text.replace(
            anchor,
            '#include "../disk_rpc.inc"\n'
            + anchor
            + "\n    if (pnsi_storage_instruction(pc)) return false;",
        )
    )
    with (work / "build.log").open("wb") as output:
        subprocess.run(
            ["make", "-j4", "TRANSLATION_ENABLED=FALSE", "SUPPORT_LINUX=FALSE"],
            cwd=home,
            stdout=output,
            stderr=subprocess.STDOUT,
            check=True,
        )
    build_driver(work, "disk", "src/si2_runtime/model_boot_disk", ["src/virtual_disk/pnvb_block.c"])
    build_log(work)
    return home / "phoe-harness"


def build_log(work: Path) -> None:
    build_driver(work, "log", "src/lifecycle/cx64/cx64_logfile", [])


def build_driver(work: Path, name: str, base: str, extra: list[str]) -> None:
    elf = work / (name + ".elf")
    subprocess.run(
        [*BUILD, "-Wl,-T," + base + ".ld", base + ".c", *extra, "-o", elf], cwd=ROOT, check=True
    )
    subprocess.run(
        ["arm-none-eabi-objcopy", "-O", "binary", elf, work / (name + ".bin")], check=True
    )


def command(work: Path, out: Path) -> list[str]:
    return [
        str(work / "firebird" / HEADLESS / "phoe-harness"),
        "--model",
        "cx2",
        "--summary",
        str(out / "result.json"),
        "--no-instruction-tail",
        "--trace-limit",
        "0",
        "--io-trace-limit",
        "0",
        "--max-instructions",
        "3600000000",
        "--max-wall-seconds",
        "480",
        "--stop-on-fault",
        "--frame",
        str(out / "frame.ppm"),
        "--frame-dir",
        str(out),
    ]


def summary(out: Path, stop: str) -> dict[str, Any]:
    result: dict[str, Any] = json.loads((out / "result.json").read_bytes())
    if (result["model"], result["product"], result["ram_mib"], result["stop_reason"]) != (
        "cx2",
        0x1D0,
        64,
        stop,
    ):
        raise RuntimeError(f"unexpected {result['stop_reason']} at {result['pc']:#x}, see {out}")
    return result


def prepare(rom: Path, nand: Path, work: Path) -> None:
    work.mkdir(mode=0o700)
    build(work)
    # Keep all originals immutable. Snapshots use the absolute private copy.
    shutil.copyfile(rom, work / "boot.img")
    shutil.copyfile(nand, work / "flash.img")
    cmd = [
        *command(work, work),
        "--boot1",
        str(work / "boot.img"),
        "--flash",
        str(work / "flash.img"),
        "--stop-pc",
        hex(BASE),
        "--max-guest-us",
        "30000000",
        "--dump",
        hex(BASE),
        "0x136074c",
        str(work / "entry.bin"),
        "--snapshot-out",
        str(work / "entry.snp"),
    ]
    with (work / "startup.log").open("wb") as log:
        subprocess.run(cmd, stdout=log, stderr=subprocess.STDOUT, check=True)
    if summary(work, "stop-pc")["pc"] != BASE:
        raise ValueError("no OS entry")
    bindings((work / "entry.bin").read_bytes())
    print("Ready at the CX II non-CAS 6.4.0.74 OS entry")


def bindings(image: bytes) -> dict[int, int]:
    for address, expected in SITES.items():
        if struct.unpack_from("<I", image, address - BASE)[0] != expected:
            raise ValueError(f"unexpected guest site {address:#x}")
    if image[EMBED - BASE : EMBED - BASE + len(DEFAULT_ZIP)] != DEFAULT_ZIP:
        raise ValueError("unexpected embedded resource path")
    changes: dict[int, int] = {}

    def select(site: int, old: bytes, new: bytes, reason: str) -> None:
        if image[site - BASE : site - BASE + 4] != old:
            raise ValueError(reason)
        changes[site] = int.from_bytes(new, "little")

    omit_os_install(bytearray(image), select)
    return changes


def branch(site: int, target: int, link: bool = False) -> int:
    diff = target - site - 8
    if diff % 4 or not -(1 << 25) <= diff < (1 << 25):
        raise ValueError("unaligned or distant guest entry")
    return (0xEB000000 if link else 0xEA000000) | ((diff // 4) & 0xFFFFFF)


def modules(
    work: Path, out: Path, sectors: int, *, gate: Path | None = None, reserve_cx: bool = False
) -> tuple[list[str], int]:
    layout = gate if gate is not None else work
    text = subprocess.check_output(
        ["arm-none-eabi-nm", "--defined-only", layout / "disk.elf"], text=True
    )
    symbols = {
        name: int(addr, 16) for addr, _, name in (line.split() for line in text.splitlines())
    }
    code = (layout / "disk.bin").read_bytes()
    log = (work / "log.bin").read_bytes()
    if len(code) > LOG - CODE or len(log) > 4096:
        raise ValueError("module is larger than its allocation")
    module = bytearray(code.ljust(LOG - CODE, b"\0") + log.ljust(4096, b"\0"))
    struct.pack_into("<I", module, symbols["pnsi_sectors"] - CODE, sectors)
    (out / "driver.bin").write_bytes(module)
    (out / "resource.path").write_bytes(b"A:/phoe-embed.zip".ljust(len(DEFAULT_ZIP), b"\0"))
    changes = bindings((work / "entry.bin").read_bytes())
    changes.update(
        {
            0x10429E70: 0x11700000 if gate is not None or reserve_cx else LOG + 0x1000,
            0x104A8560: 0xE51FF004,
            0x104A8564: symbols["pnsi_register_disk"],
            0x104DFD7C: branch(0x104DFD7C, symbols["pnvb_rel_flush_bridge"], True),
            0x1007D5A4: branch(0x1007D5A4, symbols["pnsi_mount_resources"]),
            0x1002E9C4: branch(0x1002E9C4, LOG, True),
            0x1007D548: branch(0x1007D548, LOG + 0x400),
        }
    )
    args = [
        "--load",
        hex(CODE),
        str(out / "driver.bin"),
        "--load",
        hex(EMBED),
        str(out / "resource.path"),
    ]
    for site, word32 in changes.items():
        args += ["--set32", hex(site), hex(word32)]
    if gate is not None:
        config = symbols["pnsg_config"] - CODE
        if struct.unpack_from("<I", code, config + 20)[0] != sectors:
            raise ValueError("resident and guest sector counts differ")
        return args, 0
    return args, symbols["pnsi_model_transfer"]


def capacity(seed: Path) -> int:
    with seed.open("rb") as f:
        h = bytearray(f.read(PAGE))
    if len(h) != PAGE or h[:8] != b"PNSTX03\0" or word(h, 8) != 3:
        raise ValueError("not a PNST v3 factory volume")
    check(h, 52, True)
    sectors = word(h, 20)
    if (
        h[32:47] != CX_PREFIX
        or h[47] not in SIZES
        or h[47] * 512 != sectors
        or seed.stat().st_size != (11 + sectors) * PAGE
    ):
        raise ValueError("expected a non-CAS disk of the declared length")
    return sectors


def calculate_keys() -> list[str]:
    """Select Scratchpad and enter 2 + 3 on the ordinary keypad."""
    keys = []
    for t, row, col in ((19, 0, 1), (21, 6, 4), (22, 6, 2), (23, 1, 3), (24, 0, 1)):
        for dt, state in ((0, "1"), (180000, "0")):
            keys += ["--key-at-us", str(t * 1000000 + dt), str(row), str(col), state]
    return keys


def run(work: Path, out: Path, disk: Device, sectors: int, action: str, sample: Path) -> None:
    out.mkdir(mode=0o700)
    args, entry = modules(work, out, sectors)
    cmd = [*command(work, out), "--snapshot-in", str(work / "entry.snp"), *args]
    if action == "setup":
        # Normal press/release pairs accept language, font and Welcome.
        for t in (11000000, 13700000, 16200000):
            cmd += [
                "--frame-at-us",
                str(t),
                "--key-at-us",
                str(t),
                "0",
                "1",
                "1",
                "--key-at-us",
                str(t + 140000),
                "0",
                "1",
                "0",
            ]
        cmd += ["--max-guest-us", "24000000"]
    else:
        cmd += ["--usb-after-us", "17500000", "--max-guest-us", "65000000", "--stop-after-usb"]
        if action == "send":
            cmd += ["--send-file", str(sample), "/w35.tns"]
        elif action == "get":
            cmd += ["--get-file", "/w35.tns", str(out / "readback.tns")]
        else:
            raise ValueError(action)
    counts = execute(cmd, out, entry, disk, sectors)
    info = summary(out, "guest-time-limit" if action == "setup" else "usb-actions-complete")
    if not counts.get("read") or (action != "get" and not counts.get("write")):
        raise RuntimeError("guest did not use the selected block device")
    if action == "get" and (out / "readback.tns").read_bytes() != sample.read_bytes():
        raise ValueError("cold file mismatch")
    (out / "io.json").write_text(json.dumps(counts) + "\n")
    print(action, info["stop_reason"], counts, flush=True)


def demo(work: Path, seed: Path, out: Path) -> None:
    sectors = capacity(seed)
    out.mkdir(mode=0o700)
    sample = out / "sample.tns"
    sample.write_bytes(random.Random(35).randbytes(256 * 1024))
    raw = out / "logical.raw"
    with seed.open("rb") as src, raw.open("xb") as dst:
        src.seek(11 * PAGE)
        shutil.copyfileobj(src, dst)
    for action in ("setup", "send", "get"):
        with raw.open("r+b") as f:
            run(work, out / action, Local(f), sectors, action, sample)
    print("OK: 262144 bytes after a fresh guest boot")


if __name__ == "__main__":
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="task", required=True)
    for task, names in (("prepare", ("rom", "nand", "work")), ("demo", ("work", "seed", "out"))):
        p = sub.add_parser(task)
        for name in names:
            p.add_argument(name, type=lambda s: Path(s).resolve())
    args = parser.parse_args()
    if args.task == "prepare":
        prepare(args.rom, args.nand, args.work)
    else:
        demo(args.work, args.seed, args.out)
