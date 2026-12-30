"""Check the two linked SRAM stages and shared stock functions inside launcher.tns."""

import argparse
from pathlib import Path
from struct import pack

from boot_layers import expand
from boot_package import (
    COMPACT_TAG,
    ENTRY,
    HOST_SLOTS,
    OS,
    PROFILE,
    guest_directory,
    read_module,
    unpack,
)
from elftools.elf.elffile import ELFFile
from resident_fast import CM_LOOPS, CX_LOOPS
from resident_pages import private_pages

# These are complete position-independent functions. Do not mask differing
# addresses in other functions: their callbacks and DRAM limits are host ABI.
KERNELS = (
    "LzmaDec_DecodeReal2",
    "LzmaDec_DecodeToDic",
    "LzmaDec_TryDummy",
    "sha256_block_data_order",
    "pn_sha256_zero_block",
    "memcpy",
    "memmove",
    "memset",
    "pnba_advance",
)
SHARED = (
    "pnnest_handoff_valid",
    "pnnest_instance31",
    "pnnest_setup31",
    "pnnest_setup_capacity31",
    "pnnest_disk_space31",
    "pnnest_rel31_scan",
    "pn_disk_select",
    "pn_disk_remember",
)


def symbols(path: Path) -> dict[str, tuple[int, int]]:
    with path.open("rb") as source:
        elf = ELFFile(source)
        table = elf.get_section_by_name(".symtab")
        return {
            s.name: (int(s["st_value"]), int(s["st_size"])) for s in table.iter_symbols() if s.name
        }


def resident_code(files: Path, launcher: bytes) -> int:
    """Recover actual pages via the PNRT directory, including both copies."""
    host = (files / "runtime/host.pnrt.tns").read_bytes()
    if not host[8 + HOST_SLOTS * ENTRY.size] & 1:
        raise ValueError("host directory does not advertise sparse PNVD")
    residents: dict[int, bytearray] = {}
    for i in range(HOST_SLOTS):
        family, offset, length, _ = ENTRY.unpack_from(host, 8 + i * ENTRY.size)
        if not family:
            continue
        if family in residents:
            raise ValueError(f"duplicate resident for host family {family}")
        data = bytearray()
        if expand(host[offset : offset + length], data) != length or not data:
            raise ValueError(f"invalid resident for host family {family}")
        residents[family] = data

    index = (files / "runtime/guest.pnrt.tns").read_bytes()
    kernels: dict[str, bytes] = {}
    families = set()
    size, _ = guest_directory(index)
    for key, pos, _, _ in ENTRY.iter_unpack(index[8 : size - 8]):
        if not key:
            continue
        family, identity, _ = PROFILE.unpack_from(index, pos - PROFILE.size)
        descriptor = index[pos : pos + 128]
        if index.startswith(COMPACT_TAG):
            module = read_module(files / "runtime", index, key, identity)
            size_module, _ = guest_directory(module)
            (descriptor,) = (
                module[address : address + 128]
                for ident, address, _, _ in ENTRY.iter_unpack(module[8 : size_module - 8])
                if ident == key
                and PROFILE.unpack_from(module, address - PROFILE.size)[:2] == (family, identity)
            )
        if descriptor in launcher:
            raise ValueError("guest-specific header linked into launcher")
        for path in (files / "os").glob("*.pnos.tns"):
            with path.open("rb") as stream:
                header = OS.unpack(stream.read(OS.size))
            if header[1] == key and header[-2] == identity:
                break
        else:
            raise ValueError("guest profile has no matching PNOS")
        image = unpack(files, Path(path.name), family=family)
        # Check the full resident after guest overlays have been applied.
        # Two bindings of one host must consume exactly the same host bytes.
        if family not in residents or residents[family] not in image:
            raise ValueError(f"{path.name} changed the resident of host family {family}")
        pages = private_pages(bytearray(image), family == 1)
        # Validate the final FX callback, after host and edition overlays.
        guard = (files.parent / "sparse_guard.bin").read_bytes()
        branch = pack("<I", 0xEA000000 | ((0x1153BC30 - 0x11538084 - 8) >> 2))
        if (
            not guard
            or image[0x153BC30 : 0x153BC30 + len(guard)] != guard
            or image[0x1538084:0x1538088] != branch
            or any(image[0x153BEC0:0x153BF9C])
        ):
            raise ValueError("missing sparse admission hook or occupied storage map")
        adapter = files.parent / ("sparse-cx" if family == 1 else "sparse-cm")
        with (adapter / "adapter.elf").open("rb") as stream:
            elf = ELFFile(stream)
            section = elf.get_section_by_name(".text")
            start = section["sh_addr"]
            at = pages[start & -4096] + start % 4096
            if image[at : at + section.data_size] != section.data():
                raise ValueError("resident sparse adapter differs from its linked code")
            symbols = elf.get_section_by_name(".symtab")
            hooks = pack(
                "<3I",
                *(
                    symbols.get_symbol_by_name("sparse_" + name)[0]["st_value"] | 1
                    for name in ("seek", "read", "write")
                ),
            )
            if not any(hooks in image[pos : pos + 4096] for pos in pages.values()):
                raise ValueError("resident file operations omit the sparse adapter")
        profile = CX_LOOPS if family == 1 else CM_LOOPS
        for name, address, size in (
            ("copy", profile.copies[0], 0x158),
            ("move", profile.copies[1], 0x158),
            ("spare", profile.hamming, 244),
            ("lock", profile.lock, 24),
            ("read FIFO", profile.read_fifo, 44),
            ("flag scan", profile.groups, 36),
            ("flag advance", profile.groups + 204, 84),
            ("interleave", profile.interleave, 116),
        ):
            start = pages[address & -4096] + address % 4096
            code = image[start : start + size]
            if len(code) != size or kernels.setdefault(name, code) != code:
                raise ValueError(f"resident {name} differs on {path.name}")
        families.add(family)
    if families != {1, 2} or families != residents.keys():
        raise ValueError("missing or unused host family in unified release")
    print(
        f"PNRT: {len(residents)} independent host streams, {sum(map(len, residents.values()))} decoded bytes"
    )
    return sum(map(len, kernels.values()))


def check(build: Path) -> None:
    linked = build / "launcher"
    prg = (build / "files/launcher.tns").read_bytes()
    body = (linked / "launcher.bin").read_bytes()
    if not body or not prg.endswith(body):
        raise ValueError("launcher.tns does not contain the linked program")
    names = symbols(linked / "launcher.elf")
    for name in SHARED:
        if name not in names or "cx_" + name in names:
            raise ValueError(f"expected a single shared {name} in launcher.tns")

    # Validate bytes at the linked symbols, not an unattached .o or report.
    previous: dict[str, bytes] = {}
    for name, stem in (
        ("pn_sram_blob", build / "cm/compressed-sram"),
        ("cx_pn_sram_blob", linked / "sram"),
    ):
        binary = stem.with_suffix(".bin").read_bytes()
        image = body[names[name][0] : names[name][0] + len(binary)]
        if image != binary:
            raise ValueError(f"stale stage in launcher.tns at {name}")
        functions = symbols(stem.with_suffix(".elf"))
        base = functions["pn_compressed_sram"][0]
        for kernel in KERNELS:
            if kernel not in functions:
                raise ValueError(f"{name} is missing {kernel}")
            addr, size = functions[kernel]
            offset = addr - base
            if not (0 <= offset < offset + size <= len(image)):
                raise ValueError(f"invalid function span for {name}/{kernel}")
            code = image[offset : offset + size]
            if previous.setdefault(kernel, code) != code:
                raise ValueError(f"CM and CX differ in {kernel} inside launcher.tns")
    shared = resident_code(build / "files", prg)
    print(f"PNRT: {shared} matching resident bytes")
    print(
        f"launcher.tns: {len(SHARED)} shared stock functions, {sum(map(len, previous.values()))} matching SRAM function bytes"
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    check(parser.parse_args().build)
