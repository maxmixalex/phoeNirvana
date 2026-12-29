"""Bind only Ndless service stubs to the 4.5 desktop in a disposable Firebird image."""

import struct
import subprocess
from pathlib import Path

from test_cx_stage import SERVICES

NATIVE = {
    **SERVICES,
    "stage_alloc": SERVICES["stock_alloc"],
    "pn_fopen": SERVICES["open_file"],
    "pn_fread": SERVICES["read_file"],
    "pn_fclose": SERVICES["close_file"],
    "pn_malloc": SERVICES["stock_alloc"],
    "pn_free": SERVICES["stage_free"],
    "pn_fseek": SERVICES["seek_file"],
    "pn_fwrite": 0x10439C8C,
    "pn_mkdir": 0x1043FD84,
    "pn_rmdir": 0x10441740,
    "pn_unlink": 0x10441BB4,
    "pn_rename": 0x104414F4,
    "pn_errno_addr": 0x10430244,
    "pn_ferror": 0x10438F1C,
    "pn_touchpad_read": 0x102452D0,
    "pn_nu_open": 0x1044360C,
    "pn_nu_close": 0x104435B4,
    "pn_nu_truncate": 0x104433E4,
}
STUB = {
    "pn_control_irqs": 0,
    "interrupts": 0,
    "dialog": 0,
    "pn_show_dialog": 0,
    "hwtype": 1,
    "subtype": 0,
    "available": 1,
}


def instrument(out: Path, body: bytes) -> None:
    binary = bytearray(body)
    allocator = None
    nm = subprocess.check_output(["arm-none-eabi-nm", out / "launcher.elf"], text=True)
    for row in nm.splitlines():
        parts = row.split()
        if len(parts) != 3 or parts[1] != "T":
            continue
        name = parts[2]
        if name not in NATIVE and name not in STUB:
            continue
        addr = int(parts[0], 16)
        start, swi, end = struct.unpack_from("<III", binary, addr)
        if (start, swi >> 24, end) != (0xE92D4010, 0xEF, 0xE8BD8010):
            raise ValueError(f"unexpected service stub: {name}")
        if name == "stage_alloc":
            allocator = addr
        if name in NATIVE:
            struct.pack_into("<III", binary, addr, 0xE59FF000, 0xE1A00000, NATIVE[name])
        else:
            struct.pack_into("<III", binary, addr, 0xE3A00000 | STUB[name], 0xE12FFF1E, 0xE1A00000)
    (out / "desktop.bin").write_bytes(binary)
    if allocator is not None:
        # Reject requests larger than 1 MiB in the model adapter. All
        # smaller reservations use the same stock allocator as before.
        delta = len(binary) - (allocator + 8)
        if delta < 0 or delta % 4 or delta >= 1 << 25:
            raise ValueError("misplaced model allocation shim")
        struct.pack_into("<I", binary, allocator, 0xEA000000 | (delta // 4))
        binary.extend(
            struct.pack(
                "<5I",
                0xE3500601,  # cmp r0,#0x100000
                0x83A00000,  # movhi r0,#0
                0x812FFF1E,  # bxhi lr
                0xE51FF004,  # ldr pc,[pc,#-4]
                NATIVE["stage_alloc"],
            )
        )
        (out / "desktop-fragmented.bin").write_bytes(binary)
