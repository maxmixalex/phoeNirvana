"""Apply the shared 6.4.0.74 guest fixes after guest edits, before encoding PNRT.

Existing CAS overlays already carry these edits. The same code and policy are
used for both guests. All preimage checks happen on the build host.
"""

import struct
import subprocess
from pathlib import Path
from typing import TYPE_CHECKING
from zlib import crc32

from elftools.elf.elffile import ELFFile
from phoeplatform.guest64_sync import patch_kpc_touch, patch_notification
from phoeplatform.guest64_usb import patch_usb_host

if TYPE_CHECKING:
    SITES: tuple[tuple[int, int, int, str, str], ...]
    WRAPPER: int
    FIELDS: tuple[int, ...]
else:
    from si34_cm24_cleanup import FIELDS
    from si34_cm24_usb_log_policy import SITES, WRAPPER

ROOT = Path(__file__).resolve().parents[1]
BASE = 0x10000000
# Section, CAS / non-CAS starts, original span and CRC (same ARM code on both).
LOOPS = (
    (".fill", 0x10034440, 0x10034330, 0x70, 0xEF47722D),
    (".copy", 0x1002C640, 0x1002C530, 0x78, 0x74A77205),
    (".damage", 0x10066B04, 0x10066EC4, 0x30, 0xFBA8D342),
    (".text", 0x10421458, 0x10420438, 0x7C, 0xC6A72530),
)


def _assemble(out: Path) -> dict[str, bytes]:
    result: dict[str, bytes] = {}
    for name in ("cx64_raster", "cm24_fixed_lookup"):
        obj = out / f"{name}.o"
        source = ROOT / f"src/compat/{name}.S"
        subprocess.run(
            ["arm-none-eabi-gcc", "-mcpu=arm926ej-s", "-marm", "-c", source, "-o", obj],
            check=True,
        )
        with obj.open("rb") as f:
            for section in ELFFile(f).iter_sections():
                if section["sh_type"] in ("SHT_REL", "SHT_RELA"):
                    raise ValueError(f"{name} requires relocation")
                if section["sh_flags"] & 4 and section["sh_size"]:
                    result[section.name] = section.data()
    return result


def _loops(image: bytearray, cx: bool, out: Path) -> None:
    code = _assemble(out)
    for name, cas, noncas, span, expected in LOOPS:
        offset = (noncas if cx else cas) - BASE
        body = code[name]
        if len(body) != (0x64 if name == ".text" else span):
            raise ValueError(f"unexpected guest loop length {name}")
        if image[offset : offset + len(body)] == body:
            continue
        if crc32(image[offset : offset + span]) != expected:
            raise ValueError(f"unexpected guest loop {name}")
        # The fixed pool lookup uses a PC-relative BL (same displacement)
        # and the guest-specific literal at entry + 0x7c, outside this write.
        image[offset : offset + len(body)] = body


def _cleanup(image: bytearray, cx: bool) -> None:
    start = (0x103634E4 if cx else 0x10364504) - BASE
    stub = (0x1032803C if cx else 0x1032905C) - BASE
    free = (0x104200C8 if cx else 0x104210E8) - BASE
    if struct.unpack_from("<I", image, stub)[0] != 0xEA03E021 or struct.unpack_from(
        "<3I", image, free
    ) != (0xE92D4010, 0xE2504000, 0x08BD8010):
        raise ValueError("expected the native null-safe free")
    before = crc32(image[start : start + 128])
    if before == 0x3FDC1FE0:
        return
    if before != 0xFEFF39F5:
        raise ValueError("unexpected owned-pointer cleanup")
    for i, field in enumerate(FIELDS):
        # Clear each owned field before its original BL free, even on reentry.
        struct.pack_into("<2I", image, start + 0x14 + i * 16, 0xE3A01000, 0xE5841000 | field)


def _usb(image: bytearray, cx: bool) -> None:
    # Only routine NavNet lifecycle messages. Errors retain their severity.
    delta = 0x308 if cx else 0
    for move, call, old, _, label in SITES:
        offset = move + delta - BASE
        expected = 0xEB000000 | (((WRAPPER - call - 8) // 4) & 0xFFFFFF)
        if struct.unpack_from("<I", image, call + delta - BASE)[
            0
        ] != expected or struct.unpack_from("<I", image, offset)[0] not in (
            0xE3A00000 | old,
            0xE3A00003,
        ):
            raise ValueError(f"unexpected USB site {label}")
        struct.pack_into("<I", image, offset, 0xE3A00003)
    # Operation 1 (File Sent) takes the original cleanup. Leave 4 (delete)
    # and every other notification on the original paths.
    site = (0x102F243C if cx else 0x102F2F64) - BASE
    compare, branch, *tail = struct.unpack_from("<5I", image, site - 4)
    if (
        compare != 0xE3550001
        or branch not in (0x0A000012, 0x0A000001)
        or tail != [0xE3550004, 0x0A000003, 0xE1A00004]
    ):
        raise ValueError("unexpected File Sent handler")
    struct.pack_into("<I", image, site, 0x0A000001)


def install_shared(image: bytearray, cx: bool, out: Path) -> None:
    def replace(address: int, old: bytes, new: bytes, reason: str) -> None:
        start = address - BASE
        span = slice(start, start + len(old))
        if image[span] not in (old, new):
            raise ValueError(f"unexpected code at {address:#x} ({reason})")
        image[span] = new

    from guest_about import install_about
    from guest_io import install_io
    from guest_keypad import install_keypad
    from guest_memory import install_memory

    patch_kpc_touch(replace)
    patch_notification(replace, cx)
    patch_usb_host(replace, cx)
    install_io(image, cx, out)
    install_keypad(image, cx)
    install_memory(image, cx, out)
    _loops(image, cx, out)
    _cleanup(image, cx)
    _usb(image, cx)
    from cx_guest.splash import lookup

    # Redirect only the registered DI producer. The CAS seed contains the
    # earlier CM wrapper, so call its original native producer directly.
    native = 0x1003A500 if cx else 0x1003A610
    install_about(
        image,
        cx,
        out,
        extra=(
            "-DPN_NODE_INFO",
            f"-Wl,--defsym=pn_native_get_node_info={native:#x}",
            str(ROOT / "src/identity/pn_cm_usb_info.c"),
        ),
    )
    elf = out / ("about-noncas.elf" if cx else "about-cas.elf")
    entry = lookup(elf)["pn_guest_get_node_info"]
    if entry & 3:
        raise ValueError("expected ARM getNodeInfo")
    replace(
        0x1003A3C4 if cx else 0x1003A4D4,
        struct.pack("<I", native if cx else 0x1171574C),
        struct.pack("<I", entry),
        "getNodeInfo",
    )
