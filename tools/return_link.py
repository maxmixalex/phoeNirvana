"""Link the shared storage teardown with guest symbols before ARM code generation."""

import re
import struct
import subprocess
from functools import cache
from pathlib import Path
from typing import NamedTuple

from cx_guest.splash import lookup
from transfer_space import locate

SRC = Path(__file__).resolve().parents[1] / "src"
LIFE = SRC / "lifecycle"
BASE = 0x10000000


class Slot(NamedTuple):
    name: str
    start: int
    end: int
    gates: tuple[int, int, int]
    pause: int
    closes: int
    acquire: int
    drop: int
    sync: int
    fx: int


# Link contracts of the two resident objects. Only their external entry points
# are retained. The OS-facing code, including every lock and close, is rebuilt.
CM = Slot(
    "cm24",
    0x116CA04C,
    0x116CAF00,
    (0x116CA9E0, 0x116CAB00, 0x116CAB5C),
    0x116C2A80,
    0x116C2DE0,
    0x116CB958,
    0x116CBDAC,
    0x116C26A0,
    0x115380BC,
)
CX = Slot(
    "cx64",
    0x116D07E0,
    0x116D1658,
    (0x116D1170, 0x116D1258, 0x116D12B4),
    0x116D3130,
    0x116D35C0,
    0x116D2CBC,
    0x116D30F0,
    0x116D1F88,
    0x115380C4,
)

# Exports for data addressed through a shared page literal in the reference
# object. Each field belongs to the same structure as the relocated base.
FIELDS = {
    "PNGL_DRIVE": 0x11415000,
    "PNGL_LOGGER_STATE": 0x114AEC90,
    "PNGL_LOG_CLOSED": 0x113D6000,
    "PNGL_LOG_EVENTS": 0x1147F000,
}
LOCAL = {"PNGL_LOG_BACKING", "PNGL_LOG_PREPARED", "PNGL_RAW_CLOSE"}


@cache
def imports() -> dict[str, int]:
    service = SRC / "save_service"
    source = (LIFE / "guest_inner_return.inc").read_text()
    keys = set(re.findall(r"\bPNG\w+", source))
    macros = subprocess.check_output(
        [
            "arm-none-eabi-gcc",
            "-E",
            "-dM",
            "-DPN_GUEST_CAS=1",
            "-include",
            service / "pn_guest_lifecycle64.h",
            "-include",
            service / "pn_guest_ui64.h",
            "-xc",
            "/dev/null",
        ],
        text=True,
    )
    values = dict(re.findall(r"^#define (PNG\w+) (0x[0-9a-fA-F]+)u?$", macros, re.MULTILINE))
    return {k: int(values[k], 16) for k in sorted(keys - LOCAL)}


def resolve(symbols: dict[int, int]) -> dict[str, int]:
    return {k: symbols[FIELDS.get(k, v)] + v - FIELDS.get(k, v) for k, v in imports().items()}


def link_return(
    image: bytearray,
    work: Path,
    stem: str,
    symbols: dict[int, int],
    cx: bool,
    *,
    prepare: int = 0,
    commit: int = 0,
) -> None:
    slot = CX if cx else CM
    folder = work / "returns" / stem / slot.name
    folder.mkdir(parents=True, exist_ok=True)
    for addr in slot.gates:
        if struct.unpack_from("<I", image, addr - BASE)[0] >> 16 != 0xE92D:
            raise ValueError(f"unexpected return entry at {addr:#x}")
    after_detach = 0
    if prepare or commit:
        from switch_link import link_menu

        after_detach = link_menu(image, folder, symbols, cx, prepare, commit)
    header = folder / "imports.h"
    header.write_text(
        '#include "pn_guest_lifecycle64.h"\n#include "pn_guest_ui64.h"\n'
        + "".join(f"#undef {k}\n#define {k} {v:#x}u\n" for k, v in resolve(symbols).items())
    )
    name = slot.name
    space = locate(image)
    bindings = {
        "pn_native_free_bytes": space.target(image),
        f"pnlog_{name}_pause": slot.pause,
        f"pnlog_{name}_closes": slot.closes,
        f"pnns_{name}_acquire": slot.acquire,
        f"pnns_{name}_drop_for_teardown": slot.drop,
        f"pnfs_{name}_sync": slot.sync,
    }
    if not cx:
        bindings["pnnest_cm24_before_return"] = 0x11703938
    # ARM callers retain their addresses. BX selects the Thumb body, compiled
    # small enough to keep the existing stacks, receipts and following object.
    script = folder / "return.ld"
    script.write_text(
        "".join(f"{key} = {val:#x};\n" for key, val in bindings.items())
        + "SECTIONS {\n"
        + f".code {slot.start:#x} : {{ *(.text.ram .text.sem_idle .text.vfs_idle .text.lock "
        ".text.unlock .text.context .text.unmount .text.remove_device "
        ".text.*_quiesce .text.*_sync) }\n"
        + "".join(
            f".{kind} {addr:#x} : {{ LONG(0xe59fc000) LONG(0xe12fff1c) "
            f"LONG(pnret_{name}_inner_{kind} | 1) }}\n"
            for addr, kind in zip(slot.gates, ("quiesce", "sync", "detach"), strict=True)
        )
        + ".tail : { *(.text*) *(.rodata*) }\n"
        + "/DISCARD/ : { *(.comment*) *(.note*) *(.ARM.exidx*) *(.ARM.extab*) }\n"
        + f'ASSERT(. <= {slot.end:#x}, "storage return exceeds slot")\n}}\n'
    )
    elf = folder / "return.elf"
    binary = folder / "return.bin"
    unit = (LIFE / name if cx else LIFE) / f"{name}_inner_return.c"
    subprocess.run(
        [
            "arm-none-eabi-gcc",
            "-Os",
            "-mcpu=arm926ej-s",
            "-mthumb",
            "-mthumb-interwork",
            "-ffreestanding",
            "-ffunction-sections",
            "-fdata-sections",
            "-nostdlib",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-DPN_RETURN_LINK",
            f"-DPN_AFTER_DETACH={after_detach:#x}",
            "-DPNRET_FX_CLOSE=" + hex(slot.fx),
            f"-DPN_GUEST_CAS={int(not cx)}",
            f"-DPN_GUEST_RAM_MIB={64 if cx else 32}",
            "-DPN_CX_NEST_ENTRY=0x116d4000" if cx else "-DPN_NEST_RUNTIME",
            "-I",
            SRC / "save_service",
            "-I",
            SRC / "nest",
            "-include",
            header,
            unit,
            SRC / "save_service" / "pn_transfer_space.c",
            f"-Wl,--build-id=none,-T,{script}",
            "-o",
            elf,
        ],
        check=True,
    )
    subprocess.run(["arm-none-eabi-objcopy", "-O", "binary", elf, binary], check=True)
    code = binary.read_bytes()
    if len(code) > slot.end - slot.start:
        raise ValueError("unexpected storage return footprint")
    image[slot.start - BASE : slot.end - BASE] = code.ljust(slot.end - slot.start, b"\0")
    space.bind(image, lookup(elf)["pn_transfer_free"])
