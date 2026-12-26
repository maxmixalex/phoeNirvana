"""Build a first-generation CX Zehn launcher paired with a private flat guest."""

import argparse
import json
import os
import struct
import subprocess
import sys
import zlib
from pathlib import Path

from build_cx_close import symbols
from build_cx_gate import SHARED
from cx_live_bindings import headers
from test_cx_stock import ROOT, instance_option

PROJECT = Path(__file__).resolve().parents[2]
CM = ROOT / "legacy/CM24/source/boot"
SRC = ROOT / "src"
APP = PROJECT / "src/launcher_v2"
LENGTH = 23 << 20


def capacity_offsets(gate: Path, image: bytes, sectors: int) -> tuple[int, int]:
    """Only inactive data slots in the shared gate page are mutable here."""
    layout = symbols(gate / "disk.elf")
    offsets = []
    for key, size, delta in (("pnsi_sectors", 4, 0), ("pnsg_config", 24, 20)):
        address, length = layout[key]
        if (
            length != size
            or address & 3
            or not SHARED <= address < address + size <= SHARED + 0x4000
        ):
            raise ValueError(f"unexpected shared symbol: {key}")
        offset = address + delta - 0x10000000
        if struct.unpack_from("<I", image, offset)[0] != sectors:
            raise ValueError(f"stale payload capacity: {key}")
        offsets.append(offset)
    if offsets[0] == offsets[1]:
        raise ValueError("capacity fields overlap")
    return offsets[0], offsets[1]


def build(
    gate: Path,
    live: Path,
    guest: Path,
    out: Path,
    instance: tuple[str, str],
    *,
    model: bool = False,
) -> None:
    if guest.stat().st_size != LENGTH:
        raise ValueError("expected a 23 MiB staged guest")
    out.mkdir(mode=0o700)
    cap = gate / "cap"
    abi, expect = headers(live.read_bytes())
    (out / "live.h").write_text(abi)
    (out / "expected_stock_code.h").write_text(expect)
    (out / "pn_stage_build.h").touch()
    sectors = int(json.loads((cap / "capsule.json").read_bytes())["storage_identity"]["sectors"])
    flags = [
        "arm-none-eabi-gcc",
        "-mcpu=arm926ej-s",
        "-marm",
        "-mfloat-abi=soft",
        "-ffreestanding",
        "-fno-builtin",
        "-Os",
        "-ffunction-sections",
        "-fdata-sections",
        "-fno-jump-tables",
        "-fno-unwind-tables",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-nostdlib",
        f"-I{out}",
        f"-I{APP}",
        f"-I{CM}/include",
        f"-I{CM}/compressed",
        f"-I{CM}/compressed/freestanding",
        f"-I{SRC}/cx64_boot",
        f"-I{SRC}/boot_display",
        "-DPN_CX64_LCD",
        "-DPN_COMPRESSED_FAST_MEMORY",
    ]

    def link(name: str, script: Path, *inputs: Path | str) -> bytes:
        elf = out / f"{name}.elf"
        binary = out / f"{name}.bin"
        subprocess.run(
            [*flags, f"-Wl,-T,{script},--gc-sections", *inputs, "-o", elf], cwd=out, check=True
        )
        subprocess.run(["arm-none-eabi-objcopy", "-O", "binary", elf, binary], check=True)
        return binary.read_bytes()

    size = len(
        link(
            "sram",
            APP / "pn_cx_flat.ld",
            CM / "src/compressed_sram.S",
            APP / "pn_cx_flat.c",
            APP / "pn_cx_notes.S",
            CM / "compressed/memory.c",
        )
    )
    if not 0 < size <= 0xD000 or size % 4:
        raise ValueError("invalid SRAM stage size")
    image = guest.read_bytes()
    disk, config = capacity_offsets(gate, image, sectors)
    crc = zlib.crc32(image)
    (out / "transfer.h").write_text(
        f"#define SRAM_BYTES {size}u\n#define GATE_SECTORS {sectors}u\n"
        f"#define DISK_COUNT_AT {disk:#x}u\n#define GATE_COUNT_AT {config:#x}u\n"
        f"#define VOLUME_NAME {json.dumps(instance[1])}\n#define PAYLOAD_CRC {crc:#x}u\n"
    )
    (out / "blob.S").write_text(
        '.section .rodata.pn_sram_blob,"a",%progbits\n.balign 8\n.global pn_sram_blob\n'
        '.hidden pn_sram_blob\npn_sram_blob:\n.incbin "sram.bin"\n.section .note.GNU-stack,"",%progbits\n'
    )
    subprocess.run(
        [
            *flags,
            "-fpie",
            "-include",
            SRC / "cx64_boot/pn_cx64_decode.h",
            "-c",
            CM / "src/quiesce.c",
            "-o",
            out / "quiesce.o",
        ],
        check=True,
    )
    subprocess.run(
        [
            *flags,
            "-fpie",
            f"-I{SRC}/boot_storage",
            "-c",
            SRC / "launcher_v2/cx_stage.c",
            "-o",
            out / "cx_stage.o",
        ],
        check=True,
    )
    common: list[str | Path] = [
        "-fpie",
        "-Wl,--emit-relocs",
        f"-I{cap}",
        *(
            f"-I{SRC}/{item}"
            for item in (
                "launcher_v2",
                "boot_storage",
                "stock_container",
                "resident",
                "si3_runtime",
                "virtual_disk",
                "cx_power",
            )
        ),
        "-include",
        out / "live.h",
        "-include",
        cap / "selected.h",
        out / "quiesce.o",
        out / "blob.S",
        CM / "src/start.S",
        CM / "src/compressed_enter.S",
        CM / "src/sram_prepare.c",
        CM / "compressed/crc32.c",
        CM / "compressed/memory.c",
        APP / "pn_cx_launcher.c",
        APP / "pn_cx_notes.S",
        out / "cx_stage.o",
        SRC / "launcher_v2/pn_cx_record.c",
        SRC / "launcher_v2/pn_cx_storage.c",
        SRC / "launcher_v2/pn_live_vfs.c",
        SRC / "boot_storage/pn_cx_disk.c",
        SRC / "stock_container/stock31_selected.c",
        SRC / "stock_container/pnsc_transaction.c",
        SRC / "cx_power/stock.c",
        SRC / "cx_power/cx_capture_adc.c",
    ]
    body = link("launcher", CM / "loader.ld", *common, SRC / "cx_check/stage.S", "-lgcc")
    subprocess.run([sys.executable, CM / "tools/check_pic.py", out / "launcher.elf"], check=True)
    n = 36 + len(body)
    header = struct.pack("<4s8I", b"Zehn", 1, n, 0, 1, 0, n, 0, 12 | (1 << 8))
    (out / "launcher.tns").write_bytes(header + body)
    if model:
        direct = link(
            "desktop", CM / "loader.ld", *common, PROJECT / "tests/model/cx_desktop_api.S", "-lgcc"
        )
        if len(body) != len(direct):
            raise RuntimeError("API adapters do not have matching sizes")
        symbols = subprocess.check_output(["arm-none-eabi-nm", out / "launcher.elf"], text=True)
        start = next(
            int(row.split()[0], 16) for row in symbols.splitlines() if row.endswith(" T open_file")
        )
        if body[:start] != direct[:start] or body[start + 144 :] != direct[start + 144 :]:
            raise RuntimeError("launcher differs outside model API stubs")


def main() -> None:
    os.umask(0o077)
    cli = argparse.ArgumentParser(description=__doc__)
    for arg in ("gate", "live", "guest", "out"):
        cli.add_argument(arg, type=lambda x: Path(x).resolve())
    cli.add_argument(
        "--model", action="store_true", help="also link a test-only stock desktop API adapter"
    )
    instance_option(cli)
    build(**vars(cli.parse_args()))


if __name__ == "__main__":
    main()
