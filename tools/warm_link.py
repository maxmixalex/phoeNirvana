"""Build a resident, position-independent entry of launcher.tns."""

import struct
import subprocess
from pathlib import Path

from return_link import link_return
from warm_power import generate

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "src/launcher_v2"
BOOT = ROOT / "legacy/CM24/source/boot"


def link_switch(image: bytearray, out: Path, name: str, symbols: dict[int, int], cx: bool) -> None:
    old = 0x10000000 + len(image)
    start = {0x11700000: 0x11700000, 0x1171C000: 0x1171C000, 0x11800000: 0x11810000}[old]
    offset = symbols[0x1042AE90] - 0x10000000
    if struct.unpack_from("<I", image, offset)[0] != old:
        raise ValueError(f"{name} unrecognized guest memory origin at {offset:#x}")
    struct.pack_into("<I", image, offset, start + 0x24000)
    link_return(image, out, name, symbols, cx, prepare=start, commit=start + 8)


def launcher_resume(out: Path, cm: Path, cap: Path, debug: bool) -> Path:
    elf = out / "resume.elf"
    blob = out / "resume.bin"
    code = BOOT / "compressed"
    cmd: list[str | Path] = [
        "arm-none-eabi-gcc",
        "-mcpu=arm926ej-s",
        "-marm",
        "-Os",
        "-fpie",
        "-fvisibility=hidden",
        "-ffreestanding",
        "-fno-builtin",
        "-ffunction-sections",
        "-fdata-sections",
        "-fno-jump-tables",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-nostdlib",
        "-DPN_UNIFIED",
        "-DPN_RESIDENT_SWITCH",
        "-DPN_WARM_ENTRY",
        "-DPN_COMPRESSED_FAST_MEMORY",
        "-DZ7_SFX",
        f"-DPN_DEBUG_ALLOW_CAS={int(debug)}",
        *[
            f"-I{i}"
            for i in (
                cm,
                out,
                cap,
                APP,
                BOOT / "include",
                code,
                code / "freestanding",
                code / "vendor/7zip",
            )
        ],
        *[
            f"-I{ROOT}/src/{i}"
            for i in (
                "launcher",
                "boot_storage",
                "stock_container",
                "nest",
                "boot_display",
                "resident",
                "virtual_disk",
                "cx_power",
                "power",
            )
        ],
        "-Wl,--pic-veneer,--emit-relocs,--gc-sections,-T," + str(APP / "warm.ld"),
        APP / "warm_entry.S",
        *generate(cm.parent, out),
        *[
            APP / (i + ".c")
            for i in ("warm", "pn_switch", "pn_switch_io", "boot_package", "disk_setup", "disk_ui")
        ],
        ROOT / "src/nest/pn_nest_handoff.c",
        ROOT / "src/nest/pn_nest_retained.c",
        ROOT / "src/stock_container/pnsc_transaction.c",
        code / "memory.c",
        code / "crc32.c",
        "-lgcc",
        "-o",
        elf,
    ]
    for file in list(cmd):
        if isinstance(file, Path) and file.name in (
            "pn_switch_io.c",
            "boot_package.c",
            "disk_setup.c",
            "disk_ui.c",
            "pn_switch.c",
            "pn_nest_handoff.c",
            "pn_nest_retained.c",
            "pnsc_transaction.c",
        ):
            obj = out / ("warm-" + file.stem + ".o")
            subprocess.run(
                [
                    *cmd[: cmd.index(APP / "warm_entry.S")],
                    "-mthumb",
                    "-mthumb-interwork",
                    "-c",
                    file,
                    "-o",
                    obj,
                ],
                cwd=out,
                check=True,
            )
            cmd[cmd.index(file)] = obj
    subprocess.run(cmd, cwd=out, check=True)
    relocs = subprocess.check_output(["arm-none-eabi-objdump", "-r", "-j", ".text", elf], text=True)
    if any(x in relocs for x in ("R_ARM_ABS32", "R_ARM_GOT_BREL", "R_ARM_RELATIVE")):
        raise ValueError("absolute reference in movable switch entry")
    subprocess.run(["arm-none-eabi-objcopy", "-O", "binary", elf, blob], check=True)
    stub = out / "resume.S"
    stub.write_text(
        '.section .rodata.resume,"a",%progbits\n.balign 4\n.global pn_warm_blob,pn_warm_end\n.hidden pn_warm_blob,pn_warm_end\npn_warm_blob:\n.incbin "resume.bin"\npn_warm_end:\n.section .note.GNU-stack,"",%progbits\n'
    )
    for name in ("cx", "cm"):
        data = (out.parent / f"reader-{name}.bin").read_bytes()
        if not 0 < len(data) <= 4096:
            raise ValueError("reader exceeds reserved translation")
        (out / f"warm-{name}.bin").write_bytes(data.ljust(4096, b"\0"))
        sym = "pn_warm_reader_" + name
        with stub.open("a") as stream:
            stream.write(
                f'.section .rodata.resume,"a",%progbits\n.global {sym}\n.hidden {sym}\n{sym}:\n.incbin "warm-{name}.bin"\n'
            )
    return stub
