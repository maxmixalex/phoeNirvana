"""Install the common native About view in the two 6.4 guest overlays."""

import struct
import subprocess
from pathlib import Path

from cx_guest.boot import BASE, ROOT, branch
from cx_guest.splash import lookup

# Unused end of the linked return module. Stop before the CX Nest handoff.
CM_END = 0x116C3000
CX_END = 0x116D3DC0
SLOT = 512
CX_MODEL_CALL = 0x109D961C

# Same native message constructor and lifecycle as 0x10041648 / 0x10041538.
# Use the root sizing calls already used by the common Welcome renderer.
UI = {
    "png_create_message": (0x10041194, 0x10041084),
    "png_dialog_root": (0x1025EA4C, 0x1025E040),
    "png_minimum_size": (0x105F7408, 0x105F6268),
    "png_preferred_size": (0x105F7394, 0x105F61F4),
    "png_dialog_focus": (0x1025EBFC, 0x1025E1F0),
    "png_dialog_run": (0x1025EBE8, 0x1025E1DC),
    "png_dialog_close": (0x1025EC34, 0x1025E228),
}


def install_about(image: bytearray, cx: bool, out: Path) -> None:
    """Retain prelinked translations, live mounted capacity and live Ndless phase."""
    pnui = 0x116FA000 if cx else 0x11716000
    hook = 0x116D037C if cx else 0x116C23AC
    old = 0x10041538 if cx else 0x10041648
    start = (CX_END if cx else CM_END) - SLOT
    at = pnui - BASE
    if image[at : at + 8] != b"PNUI\x02\0\0\0":
        raise ValueError("unexpected Settings page")
    model, _, _, _, build, next_field = struct.unpack_from("<6H", image, at + 16)
    flags = [f"-Wl,--defsym={name}={pair[cx]:#x}" for name, pair in UI.items()]
    if cx:
        # The stock formatter supplies the localized brand. Borrow just the
        # suffix of the model string used by Settings, including its NUL.
        prefix = "TI-Nspire™ ".encode("utf-16-le")
        if image[at + model : at + model + len(prefix)] != prefix:
            raise ValueError("unexpected handheld label")
        flags.append(f"-Wl,--defsym=pnui_model_token={pnui + model + len(prefix):#x}")

    elf = out / ("about-noncas.elf" if cx else "about-cas.elf")
    binary = elf.with_suffix(".bin")
    subprocess.run(
        [
            "arm-none-eabi-gcc",
            "-mcpu=arm926ej-s",
            "-marm",
            "-Os",
            "-ffreestanding",
            "-nostdlib",
            "-Wall",
            "-Wextra",
            "-Werror",
            f"-DPN_GUEST_CAS={int(not cx)}",
            *flags,
            f"-Wl,--build-id=none,-Ttext={start:#x},-e,pnui_about_dialog",
            ROOT / "src/lifecycle/guest_about.c",
            "-o",
            elf,
        ],
        check=True,
    )
    subprocess.run(["arm-none-eabi-objcopy", "-O", "binary", elf, binary], check=True)
    syms = lookup(elf)
    body = binary.read_bytes()
    slot = slice(start - BASE, start - BASE + SLOT)
    if not 0 < len(body) <= SLOT or image[slot] not in (bytes(SLOT), body.ljust(SLOT, b"\0")):
        raise ValueError("return module overlaps About")
    dialog = syms["pnui_about_dialog"]
    current = struct.unpack_from("<I", image, hook - BASE)[0]
    if current not in (old, dialog):
        raise ValueError("unexpected About entry")
    if cx:
        call = branch(CX_MODEL_CALL, syms["pnui_about_model"], True)
        if struct.unpack_from("<I", image, CX_MODEL_CALL - BASE)[0] not in (
            branch(CX_MODEL_CALL, 0x109D94AC, True),
            call,
        ):
            raise ValueError("unexpected native model formatter")
        struct.pack_into("<I", image, CX_MODEL_CALL - BASE, call)

    if current == old:
        # Use the launcher's source revision instead of the seed module ID.
        # A later verification of this image must preserve its original build.
        from cx_guest.launcher import build_revision

        revision = (build_revision()[:9] + "\0").encode("utf-16-le")
        if next_field - build != len(revision) or next_field > 4096:
            raise ValueError("unexpected Settings revision slot")
        image[at + build : at + next_field] = revision
    image[start - BASE : start - BASE + len(body)] = body
    struct.pack_into("<I", image, hook - BASE, dialog)
