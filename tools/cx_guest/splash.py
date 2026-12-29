"""Bind the common drawing code to the linked recovery phase and live display."""

import subprocess
from pathlib import Path

from cx_guest.boot import BUILD, ROOT

BASE = 0x116C9000
ANIMATION_END = 0x116CA400
LIMIT = 0x116CE000


def lookup(elf: Path) -> dict[str, int]:
    text = subprocess.check_output(["arm-none-eabi-nm", "--defined-only", elf], text=True)
    return {row[2]: int(row[0], 16) for line in text.splitlines() if len(row := line.split()) == 3}


def splash(out: Path, gate: Path, font: Path | None) -> list[str]:
    if lookup(gate / "disk.elf").get("pnna_tick") != BASE:
        if font:
            raise ValueError("the guest and gateway must both include boot animation")
        return []
    if not font:
        raise ValueError("missing paired boot font")
    state = lookup(out / "nest/nest.elf")["pnbr_cm24"]
    if not 0x116D4000 <= state < 0x116FA000 - 8:
        raise ValueError("unexpected recovery stage address")
    return ["--load", hex(BASE), str(build_splash(out, font, state))]


def build_splash(out: Path, font: Path, state: int, *, shift: int = 0) -> Path:
    """Keep a one-word entry for the optional retained event observer."""
    script = out / "splash.ld"
    script.write_text(f"""ENTRY(pnna_tick)
SECTIONS {{
 . = {BASE:#x};
 .text : {{ LONG(0xeaffffff) KEEP(*(.start)) *(.text*) *(.rodata*) }}
 .data : {{ *(.data*) }}
 .bss 0x116ca3c0 : {{ *(.bss*) *(COMMON) }}
 __end = .;
 ASSERT(. <= {ANIMATION_END:#x}, "animation exceeds reservation")
 /DISCARD/ : {{ *(.ARM.exidx*) *(.ARM.extab*) *(.comment*) *(.note*) }}
}}
""")
    src = ROOT / "src/boot_display"
    elf = out / "splash.elf"
    binary = elf.with_suffix(".bin")
    subprocess.run(
        [
            *BUILD,
            "-ffunction-sections",
            "-fdata-sections",
            "-DPNBA_NATIVE_CAPTIONS",
            f"-DPN_CX_SURFACE_SHIFT={shift:#x}",
            f'-DPN_BOOT_FONT_HEADER="{font.resolve()}"',
            f"-I{ROOT}/legacy/CM24/source/boot/include",
            f"-Wl,-T,{script},--gc-sections,--defsym=pnbr_cm24={state:#x}",
            src / "pn_boot_animation.c",
            src / "pn_cx_splash.c",
            "-o",
            elf,
        ],
        check=True,
    )
    syms = lookup(elf)
    if syms["pnna_tick"] != BASE + 4 or syms["progress"] != 0x116CA3C0:
        raise ValueError("splash entry changed")
    subprocess.run(["arm-none-eabi-objcopy", "-O", "binary", elf, binary], check=True)
    binary.write_bytes(binary.read_bytes().ljust(syms["__end"] - BASE, b"\0"))
    return binary
