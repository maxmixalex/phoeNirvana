"""Install first-generation CX startup services in the Non-CAS runtime layer."""

import struct
import subprocess
from pathlib import Path

from cx_guest.boot import BASE, BUILD, ROOT, branch
from cx_guest.mount_progress import build_mount_progress, install_mount_progress
from cx_guest.splash import LIMIT, lookup

# Tail of the guest's boot animation reservation, including its private stack.
TRACE = 0x116CA400
SOURCE = ROOT / "src/cx64_boot"
CM = ROOT / "legacy/CM24/source/boot"
SITES = {
    0x10429EDC: (0xE3A00000, "pn_cx_start"),
    0x10337EC4: (0xE92D4010, "pn_cx_watch"),
    0x11538910: (0xE92D4FF7, "pn_cx_io"),
    0x116E0950: (0xE12FFF33, "pn_cx_mount"),
    0x116E08A4: (0xE59F4050, "pn_cx_failure"),
    0x103A26E4: (0xE1A0C00D, "pn_cx_native_error"),
    0x116C9000: (0xE92D47F0, "pn_cx_tick"),
}


def install(image: bytearray, out: Path) -> None:
    """The input is an assembled guest overlay, never a PNOS file."""
    install_mount_progress(
        image, build_mount_progress(SOURCE / "cx_mount_progress.S", out)
    )
    elf = out / "trace.elf"
    binary = elf.with_suffix(".bin")
    subprocess.run(
        [
            *BUILD,
            "-DPN_CX_RETAINED",
            "-ffunction-sections",
            "-fdata-sections",
            f"-I{CM}/include",
            f"-I{SOURCE}",
            f"-Wl,--gc-sections,-Ttext={TRACE:#x},-e,pn_cx_start",
            SOURCE / "pn_cx_trace.S",
            SOURCE / "pn_cx_trace.c",
            CM / "src/stage_record.c",
            ROOT / "src/boot_display/pn_cx_splash.c",
            ROOT / "src/boot_display/pn_boot_animation.c",
            "-o",
            elf,
        ],
        check=True,
    )
    subprocess.run(["arm-none-eabi-objcopy", "-O", "binary", elf, binary], check=True)
    syms = lookup(elf)
    body = binary.read_bytes()
    if (
        len(image) < LIMIT - BASE
        or any(image[TRACE - BASE : LIMIT - BASE])
        or not 0 < len(body) <= LIMIT - TRACE - 4096
    ):
        raise ValueError("CX splash reservation changed")
    image[TRACE - BASE : TRACE - BASE + len(body)] = body
    for pc, (expected, name) in SITES.items():
        if struct.unpack_from("<I", image, pc - BASE)[
            0
        ] != expected or not TRACE <= syms[name] < TRACE + len(body):
            raise ValueError(f"unexpected CX startup site {name}")
        struct.pack_into("<I", image, pc - BASE, branch(pc, syms[name]))
    for at, value in (
        (0x116E0AD8, 0x10492B34),
        (0x116E08FC, 0x116E8A80),
        (0x1042A730, 0x113AA7D4),
        (0x1042A734, 0x113AA7DC),
        (0x1042A738, 0x113AA7D8),
    ):
        if struct.unpack_from("<I", image, at - BASE)[0] != value:
            raise ValueError("guest receipt or service moved")
    # The CX II sets all eight directions after latching GPIO5 bit 1 high.
    # Keep the inherited charger and presence pins, as in CM early_port.
    pc = 0x1042A154
    if struct.unpack_from("<7I", image, pc - BASE - 16) != (
        0xE59F01A8,
        0xE5901000,
        0xE3811002,
        0xE5801000,
        0xE59F019C,
        0xE3A010FD,
        0xE5801000,
    ) or struct.unpack_from("<2I", image, 0x1042A2F4 - BASE) != (
        0x90000154,
        0x90000150,
    ):
        raise ValueError("unexpected early GPIO5 direction setup")
    struct.pack_into("<3I", image, pc - BASE, 0xE5501004, 0xE3C11002, 0xE5401004)
