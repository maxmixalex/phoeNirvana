"""Install first-generation CX startup services and bind guest diagnostics."""

import re
import struct
import subprocess
from pathlib import Path

from cx_guest.adc import install_adc
from cx_guest.boot import BASE, BUILD, ROOT, branch
from cx_guest.channels import bind_channels
from cx_guest.display import install_display
from cx_guest.mount_progress import install_gateway
from cx_guest.power import END as POWER_END
from cx_guest.power import START as POWER_START
from cx_guest.power import install_power
from cx_guest.splash import ANIMATION_END, LIMIT, lookup
from cx_guest.usb_power import install_usb_power

# Tail of the guest's boot animation reservation, including its private stack.
TRACE = ANIMATION_END
SOURCE = ROOT / "src/cx64_boot"
CM = ROOT / "legacy/CM24/source/boot"
SITES = {
    0x10429EDC: (0xE3A00000, "pn_cx_start"),
    0x10337EC4: (0xE92D4010, "pn_cx_watch"),
    0x11538910: (0xE92D4FF7, "pn_cx_io"),
    0x116E0950: (0xE12FFF33, "pn_cx_mount"),
    0x116E08A4: (0xE59F4050, "pn_cx_failure"),
    0x103A26E4: (0xE1A0C00D, "pn_cx_native_error"),
    0x116C9000: (0xEAFFFFFF, "pn_cx_tick"),
}


# Existing close-module ABI in the paired 6.4 non-CAS guest. The caller
# retains its parent window in r5 until the terminal close is requested.
RETURN_SYMBOLS = {
    "pn_cx_close_storage": 0x116D0000,
    "pn_cx_release_host": 0x116D06D8,
    "pnret_cx64_inner_sync": 0x116D1258,
    "pnret_cx64_inner_detach": 0x116D12B4,
    "pnret_cx64_native_restart": 0x116D1E08,
    "pnlog_cx64_resume": 0x116D32AC,
    "pnret_cx64_inner_receipt": 0x116D3470,
    "pnret_cx64_outer_receipt": 0x116D3570,
    "pn_cx_nest_entry": 0x116D4000,
    "pn_cx_nest_stop": 0x116D7529,
    "pn_cx_outbound_caller": 0x116DB04F,
}
RETURN_HOOKS = {
    0x116D0018: (0xEB00048E, "pn_cx_return_sync", True),
    0x116D0028: (0xEB0004A1, "pn_cx_return_detach", True),
    0x116D0038: (0xEA0001A6, "pn_cx_return_release", False),
    0x116D050C: (0xE12FFF33, "pn_cx_return_preview", True),
    0x116D07CC: (0xEBFFFE0B, "pn_cx_return_gate", False),
    0x116D1DF4: (0xE10F0000, "pn_cx_return_failed", False),
}


def stage_tags() -> tuple[int, int]:
    """Use the same journal tags as the linked guest and launcher reader."""
    tags = (ROOT / "src/cx64_boot/pn_cx_stage.h").read_text()
    words = dict(re.findall(r"PN_STAGE_BUILD_TAG([01])\s+(0x\w+)", tags))
    return int(words["0"], 16), int(words["1"], 16)


def bind_stage_tags(image: bytearray, os_id: int) -> None:
    """Bind both compiled tag comparisons without changing the retained ABI."""
    reference, build = stage_tags()
    pair = struct.pack("<II", reference, build)
    for start, end in ((POWER_START, POWER_END), (TRACE, LIMIT)):
        if image.count(pair, start - BASE, end - BASE) != 1:
            raise ValueError(f"unexpected CX stage tag literals in {start:#x}")
        struct.pack_into("<I", image, image.index(pair, start - BASE, end - BASE), os_id)


def install(image: bytearray, out: Path, font: Path) -> None:
    """The input is an assembled guest overlay, never a PNOS file."""
    install_gateway(image, out)
    install_display(image, out, font)
    install_usb_power(image, out)
    install_power(image, out)
    install_adc(image, out)
    elf = out / "trace.elf"
    binary = elf.with_suffix(".bin")
    subprocess.run(
        [
            *BUILD,
            "-DPN_CX_RETAINED",
            "-Wl,--undefined=pncm_usb_sync_log_level",
            "-Wl,--undefined=pnnest_cm24_stream_log",
            "-ffunction-sections",
            "-fdata-sections",
            f"-I{CM}/include",
            f"-I{SOURCE}",
            f"-Wl,--gc-sections,-Ttext={TRACE:#x},-e,pn_cx_start",
            SOURCE / "pn_cx_trace.S",
            SOURCE / "pn_cx_trace.c",
            ROOT / "src/lifecycle/cx64/cx64_return_guard.c",
            "-Wl,--undefined=pn_cx_nest_error",
            "-Wl,--undefined=pn_cx_nest_poll",
            *(f"-Wl,--defsym={key}={value:#x}" for key, value in RETURN_SYMBOLS.items()),
            *(f"-Wl,--undefined={name}" for _, name, _ in RETURN_HOOKS.values()),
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
        if struct.unpack_from("<I", image, pc - BASE)[0] != expected or not TRACE <= syms[
            name
        ] < TRACE + len(body):
            raise ValueError(f"unexpected CX startup site {name}")
        struct.pack_into("<I", image, pc - BASE, branch(pc, syms[name]))
    for at, value in (
        (0x1042A5D8, 0xE92D5FFF),
        (0x1042A728, 0x113AA7CC),
        (0x116E0AD8, 0x10492B34),
        (0x116E08FC, 0x116E8A80),
        (0x1042A730, 0x113AA7D4),
        (0x1042A734, 0x113AA7DC),
        (0x1042A738, 0x113AA7D8),
    ):
        if struct.unpack_from("<I", image, at - BASE)[0] != value:
            raise ValueError("guest receipt or service moved")
    # Reuse the CM Nest foreground progress points. Do not redirect the
    # watchdog globally or draw from an interrupt or terminal error loop.
    for literal in (0x116D7914, 0x116D7FE8, 0x116D8494, 0x116D865C):
        if struct.unpack_from("<I", image, literal - BASE)[0] != 0x10337EC4:
            raise ValueError("unexpected CX Nest watchdog")
        struct.pack_into("<I", image, literal - BASE, syms["pn_cx_nest_poll"])
    # Only replace paused_transfer's terminal error call. Check the Thumb
    # frame and the outbound caller before using their saved LR and receipts.
    for pc, original in (
        (0x116DAF2C, 0xB0A8B510),
        (0x116DAF50, 0xFAEAF7FC),
        (0x116DAF8A, 0xBD10B028),
        (0x116DB04A, 0xFF6FF7FF),
    ):
        if struct.unpack_from("<I", image, pc - BASE)[0] != original:
            raise ValueError(f"unexpected CX Nest frame {pc:#x}")
    delta = syms["pn_cx_nest_error"] - 0x116DAF54
    if delta & 3 or not -(1 << 22) <= delta < (1 << 22):
        raise ValueError("CX Nest error handler outside Thumb BLX range")
    struct.pack_into(
        "<HH", image, 0x116DAF50 - BASE, 0xF000 | (delta >> 12 & 2047), 0xE800 | (delta >> 1 & 2046)
    )
    for pc, (original, target, linked) in RETURN_HOOKS.items():
        if struct.unpack_from("<I", image, pc - BASE)[0] != original:
            raise ValueError(f"unexpected CX return site {pc:#x}")
        struct.pack_into("<I", image, pc - BASE, branch(pc, syms[target], linked))
    # The only returning path is an unwound busy refusal, before publication.
    # Resume the original menu cancellation path, including its state reset.
    for pc, original, replacement in (
        (0x116D07C8, 0xE92D4010, 0xE1A00005),  # mov r0,r5 (parent)
        (0x116D0524, 0xE1A00000, branch(0x116D0524, 0x116D04D8)),
    ):
        if struct.unpack_from("<I", image, pc - BASE)[0] != original:
            raise ValueError(f"unexpected CX return entry {pc:#x}")
        struct.pack_into("<I", image, pc - BASE, replacement)
    bind_channels(image, syms)
