"""Exercise [5] [9] with the non-CAS guest menu and a separate 4.5 storage process."""

import argparse
import os
import struct
import subprocess
from pathlib import Path

from build_cx_close import BASE as CONTROL
from build_cx_close import LIFE, symbols
from build_cx_resident import ARM
from cx_stream import Resident

from cx_guest.boot import branch, capacity, command, modules, summary
from cx_guest.close import CLOSE_STREAM, SETTINGS, validate_settings, validate_stream
from cx_guest.transport import execute


def menu_keys(
    start_us: int = 19000000, *, interval_us: int = 2000000, cancel: bool = False
) -> list[str]:
    """Type the Settings shortcut and then accept or cancel its confirmation."""
    args = []
    row, col = (6, 7) if cancel else (0, 1)
    for i, (r, c) in enumerate(((5, 6), (3, 3), (row, col))):
        for dt, state in ((0, "1"), (180000, "0")):
            args += ["--key-at-us", str(start_us + i * interval_us + dt), str(r), str(c), state]
    return args


def attach(work: Path, out: Path) -> tuple[list[str], int]:
    """Link the CM return flow at the CX reserved page, without restart or a storage gateway."""
    validate_stream(work)
    validate_settings(work)
    elf = out / "menu.elf"
    image = out / "menu.bin"
    disk = symbols(work / "disk.elf")
    close = disk["disk_close"][0]
    units = ("return_menu", "inner_return", "fs_sync", "namespace", "log_pause")
    subprocess.run(
        [
            *ARM,
            "-DPN_GUEST_CAS=0",
            "-DPN_GUEST_RAM_MIB=64",
            f"-DPNRET_FX_CLOSE={close:#x}u",
            "-DPNRET_INNER_PROBE=1",
            "-DPNRET_LINKED_INNER",
            "-ffunction-sections",
            "-fdata-sections",
            f"-I{LIFE.parent}",
            f"-Wl,--gc-sections,--build-id=none,-e,pnret_cx64_settings,-T,{LIFE / 'cx64_close_storage.ld'}",
            *(LIFE / f"cx64_{unit}.c" for unit in units),
            LIFE.parent / "native_return.c",
            LIFE / "cx64_control.S",
            "-o",
            elf,
        ],
        check=True,
    )
    names = symbols(elf)
    subprocess.run(["arm-none-eabi-objcopy", "-O", "binary", elf, image], check=True)
    end = max(a + n for a, n in names.values() if CONTROL <= a < CONTROL + 0x10000)
    image.write_bytes(image.read_bytes().ljust(end - CONTROL, b"\0"))
    stop = names["pnret_cx64_inner_complete"][0]
    args = ["--load", hex(CONTROL), str(image), "--stop-pc", hex(stop)]
    for site, name in (
        (SETTINGS, "pnret_cx64_settings"),
        (CLOSE_STREAM, "pnlog_cx64_close_stream"),
    ):
        args += ["--set32", hex(site), hex(branch(site, names[name][0]))]
    for filename, (address, size) in (
        ("inner", names["pnret_cx64_inner_receipt"]),
        ("closes", names["pnlog_cx64_closes"]),
        ("activations", names["pnret_cx64_activations"]),
        ("handles", disk["registered_handles"]),
    ):
        args += ["--dump", hex(address), str(size), str(out / (filename + ".bin"))]
    return args, stop


def verify(out: Path, stop: int) -> None:
    result = summary(out, "stop-pc")
    if result["pc"] != stop or result["machine_resets"] or result["unsupported_accesses"]:
        raise RuntimeError("guest did not complete an ordinary storage detach")
    if (out / "activations.bin").read_bytes() != struct.pack("<I", 2):
        raise RuntimeError("expected cancellation followed by a second menu activation")
    if (out / "closes.bin").read_bytes() != struct.pack("<4i", 1, 0, 0, 0):
        raise RuntimeError("native logger did not flush and close exactly once")
    if (out / "handles.bin").read_bytes() != bytes([255]) * 8:
        raise RuntimeError("a disk alias remained registered")
    _, stage, _, volumes, devices, _, release, status, native = struct.unpack_from(
        "<6I3i", (out / "inner.bin").read_bytes()
    )
    required = sum(1 << (ord(letter) - 65) for letter in "AEHJKL")
    if (
        stage != 6
        or volumes & required != required
        or devices & 0x3FB != 0x3FB
        or release
        or status
        or native
    ):
        raise RuntimeError(f"unexpected detach state {stage} {volumes:#x} {devices:#x} {status}")


def run(
    work: Path, harness: Path, cap: Path, flash: Path, seed: Path, out: Path, instance: str
) -> None:
    out.mkdir(mode=0o700)
    guest = out / "guest"
    guest.mkdir()
    sectors = capacity(seed)
    args, entry = modules(work, guest, sectors, reserve_cx=True)
    control, stop = attach(work, guest)
    cmd = [
        *command(work, guest),
        "--snapshot-in",
        str(work / "entry.snp"),
        *args,
        *control,
        "--max-guest-us",
        "35000000",
        "--max-instructions",
        "12000000000",
        "--stop-on-bad",
    ]
    # Cancel the first confirmation. Return through Settings again and accept.
    for t in (20, 22, 24, 26, 28):
        cmd += ["--frame-at-us", str(t * 1000000)]
    cmd += menu_keys(cancel=True) + menu_keys(25000000)
    service = Resident(harness, cap, flash, seed, out / "resident", instance)
    try:
        if sectors != service.sectors:
            raise ValueError("different logical drive size")
        counts = execute(cmd, guest, entry, service, sectors)
        verify(guest, stop)
        service.shutdown()
        print("Settings cancelled, then guest detached and stock storage released", counts)
    finally:
        service.abort()


if __name__ == "__main__":
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("work", "harness", "cap", "flash", "seed", "out"):
        parser.add_argument(arg, type=lambda x: Path(x).resolve())
    parser.add_argument("--instance", required=True)
    run(**vars(parser.parse_args()))
