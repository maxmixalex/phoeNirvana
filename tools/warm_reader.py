"""Build the read-only REL entry for the shared launcher's private RX page."""

import struct
import subprocess
from pathlib import Path

from resident_pages import BASE, limits

SRC = Path(__file__).resolve().parents[1] / "src/resident"
# The first unused slot after private .text. SRAM maps the current board's
# launcher reader page there, after decoding, before either OS uses storage.
ENTRY = {False: 0x11E0E000, True: 0x1310E000}
PTE = {False: 0x11542038, True: 0x116B6838}
MAIL = {False: 0x11539A50, True: 0x11539000}
ACTIVE = {False: 0x11E0DAE0, True: 0x1310D95C}
# Same resident ABI relative to the private arena on both boards.
STACK = {False: 0x11100000, True: 0x13100000}
STATS = {cx: top - 0x100000 + 0x2DB0 for cx, top in STACK.items()}
REL = {False: 0x10395630, True: 0x1046E8E4}
GATE = {False: 0x11539998, True: 0x11538F30}
SERVICE = {False: 0x11E03528, True: 0x131034EC}
ENTER = {False: 0x115397A0, True: 0x1153B0BC}


def build(out: Path, cx: bool) -> bytes:
    """Link an ARM entry and Thumb reader. No guest OS addresses are needed."""
    base = ENTRY[cx]
    name = "reader-cx" if cx else "reader-cm"
    script, elf, binary = (out / (name + ext) for ext in (".ld", ".elf", ".bin"))
    script.write_text(
        f"ENTRY(pn_warm_read)\nSECTIONS {{ .text {base:#x} : {{ KEEP(*(.reader)) *(.text*) *(.rodata*) }}\n"
        f' ASSERT(pn_warm_read == {base:#x} && SIZEOF(.text) <= 4096, "warm reader placement")\n'
        ' .data : { *(.data*) *(.bss*) *(.got*) } ASSERT(SIZEOF(.data) == 0, "reader globals")\n'
        " /DISCARD/ : { *(.comment*) *(.note*) *(.ARM.exidx*) *(.ARM.extab*) } }\n",
        encoding="ascii",
    )
    signature = 0x103B1860 if cx else 0x102DC6B0
    subprocess.run(
        [
            "arm-none-eabi-gcc",
            "-mcpu=arm926ej-s",
            "-mthumb",
            "-mthumb-interwork",
            "-Os",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-ffreestanding",
            "-fno-builtin",
            "-flto",
            "-nostdlib",
            "-I",
            SRC.parent / "stock_container",
            "-I",
            SRC.parent / "virtual_disk",
            f"-DPN_WARM_STATS={STATS[cx]:#x}u",
            f"-DPN_WARM_PAYLOAD={MAIL[cx]:#x}u",
            f"-DPN_WARM_ACTIVE={ACTIVE[cx]:#x}u",
            f"-DPN_STOCK31_SIGNATURE={signature:#x}u",
            f"-DPNNS_REL_PROFILE={signature:#x}u",
            f"-DPN_STOCK31_OPEN={REL[cx]:#x}u",
            f"-Wl,--build-id=none,-T,{script}",
            SRC / "pn_switch_reader.c",
            SRC / "pn_warm_reader.c",
            "-o",
            elf,
        ],
        check=True,
    )
    subprocess.run(["arm-none-eabi-objcopy", "-O", "binary", elf, binary], check=True)
    code = binary.read_bytes()
    if not 0 < len(code) <= 4096:
        raise ValueError("invalid reader length")
    return code


def install(image: bytearray, pages: dict[int, int], out: Path, cx: bool) -> None:
    """Verify the existing resident ABI. The launcher carries the code separately."""
    entry, table = ENTRY[cx], limits(cx)[0]
    top = STACK[cx]
    config = struct.unpack_from("<6I", image, GATE[cx] - BASE)
    if config != (0x33475350, table, top, SERVICE[cx], 83, 8192):
        raise ValueError("unexpected storage gateway profile")
    if struct.unpack_from("<2I", image, ENTER[cx] - BASE) != (0xE92D4FF0, 0xE10F4000):
        raise ValueError("unexpected gateway window entry")
    (coarse,) = struct.unpack_from("<I", image, table - BASE + (entry >> 20) * 4)
    pte = (coarse & -1024) + ((entry >> 12) & 255) * 4
    if (
        coarse & 1023 != 1
        or pte != PTE[cx]
        or entry in pages
        or any(image[pte - BASE : pte - BASE + 4])
    ):
        raise ValueError("private reader slot unavailable")

    def offset(addr: int) -> int:
        return pages[addr & -4096] + (addr & 4095)

    # The resident entry page has a literal reference to its state table.
    state = struct.unpack_from("<I", image, offset((SERVICE[cx] & -65536) + 0xF4))[0]
    if state != STATS[cx] or state & -4096 not in pages:
        raise ValueError("inconsistent resident state binding")
    active = offset(ACTIVE[cx])
    if image[active : active + 3] != b"A:\\":
        raise ValueError("missing private disk path")
    for delta in (0, 0x14C, 0x628, 0xB34):
        if struct.unpack_from("<I", image, offset(REL[cx] + delta))[0] != 0xE92D4800:
            raise ValueError("unexpected native REL entry")
    build(out, cx)
