"""Bind the same sparse PNST adapter inside both private REL services."""

import struct
import subprocess
from pathlib import Path

from elftools.elf.elffile import ELFFile

ROOT = Path(__file__).resolve().parents[1]


def install_sparse(image: bytearray, pages: dict[int, int], out: Path, cx: bool) -> None:
    # The CM capsule's null task page is read-only. Keep its task globals
    # from +0xb00 onwards untouched. CX uses the space after its ECC helper.
    private, code, placement, table, calls, rel = (
        (0x13000000, 0x13100000, 0x10492200, 0xDA38, 0x3B2C, 0x1046E6C4)
        if cx
        else (0x11000000, 0x11E00000, 0x10B89000, 0xDBB8, 0x3B20, 0x10395410)
    )

    def address(va: int) -> int:
        return pages[va & ~4095] + (va & 4095)

    def words(va: int, n: int) -> tuple[int, ...]:
        return struct.unpack_from(f"<{n}I", image, address(va))

    seek, read, write = words(code + table, 3)
    flush, _, native = words(code + calls - 8, 3)
    if native != code + table or not all(
        code < ptr < code + 0xE000 and ptr & 1 for ptr in (seek, read, write)
    ):
        raise ValueError("unexpected resident native file interface")
    if (
        words(code + 0x1068, 2) != (0xE92D47F0, 0xE59F4160)
        or words(code + 0xCE4, 2) != (0xE59F303C, 0xE593200C)
        or words(code + 0x11DC, 1)[0] != private + 0x3E10
        or words(code + calls - 12, 1)[0] != 0x9A4
        or not code < flush < code + 0xE000
        or words(private + 0xC0FFC, 1)[0]
    ):
        raise ValueError("unknown private allocator or flush ABI")
    # One zero-initialized pointer in the final BSS page's alignment tail.
    # Fixed disks never allocate a table. Each capsule owns a fresh arena.
    dest = out / ("sparse-cx" if cx else "sparse-cm")
    dest.mkdir(exist_ok=True)
    bindings = {
        "alloc": ("void*", "unsigned", code + 0x1068),
        "seek": ("int", "int,int,unsigned", seek),
        "read": ("int", "int,void*,unsigned", read),
        "write": ("int", "int,const void*,unsigned", write),
        "space": ("int", "int,uint8_t*,uint16_t*,uint32_t*,uint32_t*", rel),
        "flush": ("int", "int", flush),
        "sync": ("int", "void*", code + 0xCE4),
    }
    (dest / "pn_sparse_bind.h").write_text(
        f"#define SP_ANCHOR {private + 0xC0FFC:#x}u\n"
        + "".join(
            f"#define base_{name} (({ret}(*)({args})){entry:#x}u)\n"
            for name, (ret, args, entry) in bindings.items()
        )
    )
    elf = dest / "adapter.elf"
    binary = dest / "adapter.bin"
    subprocess.run(
        [
            "arm-none-eabi-gcc",
            "-mcpu=arm926ej-s",
            "-Os",
            "-mthumb",
            "-Wall",
            "-Werror",
            "-fno-builtin",
            "-ffreestanding",
            "-nostdlib",
            "-I",
            dest,
            f"-Wl,-Ttext={placement:#x},-e,sparse_seek",
            ROOT / "src/resident/pn_sparse_io.c",
            "-o",
            elf,
        ],
        check=True,
    )
    subprocess.run(["arm-none-eabi-objcopy", "-O", "binary", elf, binary], check=True)
    chunk = binary.read_bytes()
    pos = address(placement)
    if len(chunk) > 0xA00 or any(image[pos : pos + len(chunk)]):
        raise ValueError("sparse adapter would overlap live bytes")
    image[pos : pos + len(chunk)] = chunk
    with elf.open("rb") as stream:
        symbols = ELFFile(stream).get_section_by_name(".symtab")
        hooks = [
            int(symbols.get_symbol_by_name("sparse_" + name)[0]["st_value"]) | 1
            for name in ("seek", "read", "write")
        ]
    struct.pack_into("<3I", image, address(code + table), *hooks)


def install_guard(image: bytearray, out: Path) -> None:
    """The CM and CX disks share one FX callback and one admission stub."""
    base, site, address = 0x10000000, 0x11538084, 0x1153BC30
    offset = site - base
    if struct.unpack_from("<I", image, offset)[0] != 0xE92D4070:
        raise ValueError("unexpected disk I/O entry")
    elf, binary = out / "sparse_guard.elf", out / "sparse_guard.bin"
    subprocess.run(
        [
            "arm-none-eabi-gcc",
            "-nostdlib",
            "-mcpu=arm926ej-s",
            f"-Wl,-Ttext={address:#x},-e,pn_disk_admit,--defsym=pn_disk_io_continue={site + 4:#x}",
            ROOT / "src/si3_runtime/sparse_guard.S",
            "-o",
            elf,
        ],
        check=True,
    )
    subprocess.run(["arm-none-eabi-objcopy", "-O", "binary", elf, binary], check=True)
    data = binary.read_bytes()
    dest = address - base
    if len(data) > 0xD0 or any(image[dest : dest + len(data)]) or any(image[0x153BEC0:0x153BF9C]):
        raise ValueError("overlap in disk guard or storage information")
    image[dest : dest + len(data)] = data
    struct.pack_into("<I", image, offset, 0xEA000000 | ((address - site - 8) >> 2))
