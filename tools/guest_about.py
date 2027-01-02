"""Bind both native About views and USB to the boot's manufacturing record."""

import struct
import subprocess
from pathlib import Path

from cx_guest.boot import BASE, ROOT, branch
from cx_guest.launcher import CM, build_revision, host_profiles
from cx_guest.splash import lookup
from elftools.elf.elffile import ELFFile

# Permanent free space after CM's Python arena controls or CX's clock gate.
# The CM Welcome and font pages can be reclaimed after first setup.
REGIONS = ((0x116C4700, 0x116C5000), (0x116C3400, 0x116C4000))
# Reuse the read-only tail of log progress or the spare boot-data code page.
STORAGE = ((0x116D4200, 0x116D5000), (0x116C5000, 0x116C6000))
MODEL_CALL = (0x10A41398, 0x109D961C)
PRODUCT_CALL = (0x10A414BC, 0x109D9718)
PANEL_POINTER = (0x116C2CC0, 0x116D3380)
PNUI = (0x11716000, 0x116FA000)
# Both the seed and the rebuilt power module own a PNPI validator.
# The retained identity slot is fixed across those two links.
IDENTITY = (0x116FDAE4, 0x11537FC0)
UI = {
    "pnui_table": PNUI,
    "pn_native_product_id": (0x100F6478, 0x100F624C),
    "pn_native_version": (0x100F6AFC, 0x100F68D0),
    "pnui_identity": IDENTITY,
    "pn_platform_identity_valid": (0x116FD434, 0x115363A8),
    "png_orig_model": (0x10A41228, 0x109D94AC),
    "localized": (0x116C20A0, 0x116D00D0),
    "png_gc": (0x10021964, 0x10021968),
    "png_width": (0x1004CBFC, 0x1004CAD4),
    "png_create_message": (0x10041194, 0x10041084),
    "png_dialog_root": (0x1025EA4C, 0x1025E040),
    "png_minimum_size": (0x105F7408, 0x105F6268),
    "png_preferred_size": (0x105F7394, 0x105F61F4),
    "png_dialog_focus": (0x1025EBFC, 0x1025E1F0),
    "png_dialog_run": (0x1025EBE8, 0x1025E1DC),
    "png_dialog_close": (0x1025EC34, 0x1025E228),
}


def _profiles(cx: bool) -> str:
    """Link only the host family served by this power and display module."""
    versions = []
    models = {}
    # Host family and guest edition are independent. A CX running a CAS
    # guest still needs both CX and CX CAS stock names, never CM versions.
    family = "PN_BOARD_CX" if cx else "PN_BOARD_CM"
    for sig, board, model, release in host_profiles():
        if board.removesuffix("_CAS") != family:
            continue
        versions.append(f'case {sig}u: return u"{release}";')
        models[board] = model
    labels = [f'case {board}: return u"TI-Nspire™ {model}";' for board, model in models.items()]
    usb = [
        f'case {board}: return "TI-Nspire {model.replace("CM-C", "CM")}";'
        for board, model in models.items()
    ]
    return (
        "static const uint16_t* pnui_stock(uint32_t sig){switch(sig){"
        + "".join(versions)
        + 'default: return u"—";}}\n'
        + "static const uint16_t* pnui_device(uint32_t product){switch(product){"
        + "".join(labels)
        + 'default: return u"—";}}\n'
        + "const char* pn_guest_usb_name(uint32_t product){switch(product){"
        + "".join(usb)
        + "default: return NULL;}}\n"
    )


def identity_validator(image: bytes | bytearray, cx: bool) -> int:
    """Locate the linked PNPI routine in either the input or rebuilt power slot."""
    lo, hi = (0x1536000, 0x1537FBC) if cx else (0x16FC000, 0x16FE000)
    # The stock catalog can change the distance to the literal pool. Match
    # the ARM prologue and follow the actual loads of the two PNPI words.
    head = struct.pack("<II", 0xE92D4070, 0xE2504000)
    tag = struct.pack("<II", 0x49504E50, 0x00400001)
    entry = image.find(head, lo, hi)
    pool = image.find(tag, lo, hi)
    if (
        entry < lo
        or (entry | pool) & 3
        or pool < entry + 48
        or image.count(head, lo, hi) != 1
        or image.count(tag, lo, hi) != 1
    ):
        raise ValueError("unexpected platform identity validator")
    literals = [
        pc + 8 + (word & 0xFFF)
        for pc in range(entry + 8, entry + 48, 4)
        if (word := struct.unpack_from("<I", image, pc)[0]) & 0xFFFF0000 == 0xE59F0000
    ]
    if literals[:2] != [pool, pool + 4]:
        raise ValueError("platform identity literals do not match the validator")
    return BASE + entry


def install_about(image: bytearray, cx: bool, out: Path, *, extra: tuple[str, ...] = ()) -> None:
    """Keep the existing native menu dispatcher, locale page, disk and Ndless imports."""
    at = PNUI[cx] - BASE
    if image[at : at + 8] != b"PNUI\x02\0\0\0":
        raise ValueError("unexpected Settings page")
    if not cx and struct.unpack_from("<I", image, 0x116FC9D4 - BASE)[0] + 16 != IDENTITY[cx]:
        raise ValueError("unexpected CM power capture destination")
    start, end = REGIONS[cx]
    extra_start, extra_end = STORAGE[cx]
    source = ROOT / "src/lifecycle"
    imports = {name: pair[cx] for name, pair in UI.items()}
    imports["pn_platform_identity_valid"] = identity_validator(image, cx)
    imports["pnui_storage_ops"] = PNUI[cx] + 4096 - 12
    flags = [f"-Wl,--defsym={name}={address:#x}" for name, address in imports.items()]
    flags.append(
        "-Wl,--defsym=pnui_revision=0x11537fbc"
        if cx
        else "-Wl,--defsym=pncm31_service_identity_c=0x1171300c"
    )
    (out / "pnui_profiles.inc").write_text(_profiles(cx), encoding="utf-8")
    elf = out / ("about-noncas.elf" if cx else "about-cas.elf")
    binary = elf.with_suffix(".bin")
    script = elf.with_suffix(".ld")
    script.write_text(f"""ENTRY(pnui_show)
SECTIONS {{
 . = {start:#x};
 .text : {{ *(.text*) *(.data*) }}
 .bss : {{ *(.bss*) *(COMMON) }}
 .end : {{ BYTE(0) }}
 ASSERT(. <= {end:#x}, "guest identity module exceeds reservation")
 . = {extra_start:#x};
 .storage : {{ KEEP(*(.storage.hooks)) *(.storage.code) *(.rodata*) }}
 ASSERT(. <= {extra_end:#x}, "storage display exceeds reservation")
 /DISCARD/ : {{ *(.ARM.exidx*) *(.ARM.extab*) *(.comment*) *(.note*) }}
}}
""")
    subprocess.run(
        [
            "arm-none-eabi-gcc",
            "-mcpu=arm926ej-s",
            "-marm",
            "-Os",
            "-ffreestanding",
            "-fno-jump-tables",
            "-nostdlib",
            "-Wall",
            "-Wextra",
            "-Werror",
            f"-DPN_GUEST_CAS={int(not cx)}",
            f"-I{source}",
            f"-I{CM}/include",
            f"-I{out}",
            *flags,
            f"-Wl,--emit-relocs,--build-id=none,-T,{script}",
            source / "guest_about.c",
            *extra,
            "-o",
            elf,
        ],
        check=True,
    )
    subprocess.run(
        ["arm-none-eabi-objcopy", "-O", "binary", "-R", ".storage", elf, binary], check=True
    )
    syms = lookup(elf)
    if [syms[n] - extra_start for n in ("pnui_capacity", "pnui_more", "pnui_capture")] != [
        0,
        20,
        40,
    ]:
        raise ValueError("unexpected Status hooks")
    with elf.open("rb") as stream:
        storage = ELFFile(stream).get_section_by_name(".storage").data()
    area = slice(extra_start - BASE, extra_end - BASE)
    storage = storage.ljust(extra_end - extra_start, b"\0")
    if image[area] not in (bytes(len(storage)), storage):
        raise ValueError("storage display overlaps existing runtime")
    body = binary.read_bytes().ljust(end - start, b"\0")
    slot = slice(start - BASE, end - BASE)
    if len(body) != end - start or image[slot] not in (bytes(len(body)), body):
        raise ValueError("guest identity module overlaps existing runtime")
    hook = PANEL_POINTER[cx] - BASE
    old = 0x116D0199 if cx else 0x116C21A9
    current = struct.unpack_from("<I", image, hook)[0]
    if current not in (old, syms["pnui_show"]):
        raise ValueError("unexpected About entry")
    site = MODEL_CALL[cx]
    call = branch(site, syms["pnui_about_model"], True)
    if struct.unpack_from("<I", image, site - BASE)[0] not in (
        branch(site, 0x109D94AC if cx else 0x116C23B0, True),
        call,
    ):
        raise ValueError("unexpected native model formatter")

    product = PRODUCT_CALL[cx]
    label = branch(product, syms["pn_guest_product_id"], True)
    if struct.unpack_from("<I", image, product - BASE)[0] not in (
        branch(product, UI["pn_native_product_id"][cx], True),
        label,
    ):
        raise ValueError("unexpected About product ID producer")
    struct.pack_into("<I", image, product - BASE, label)

    if current == old:
        # Use the launcher's source revision instead of the seed module ID.
        # Rechecking an installed image keeps its original build.
        build, next_field = struct.unpack_from("<2H", image, at + 24)
        revision = (build_revision()[:9] + "\0").encode("utf-16-le")
        if next_field - build != len(revision) or next_field > 4096:
            raise ValueError("unexpected Settings revision slot")
        image[at + build : at + next_field] = revision
    image[area] = storage
    image[slot] = body
    struct.pack_into("<I", image, site - BASE, call)
    struct.pack_into("<I", image, hook, syms["pnui_show"])


# Common native Status layout. Match both row assignments, their
# PC-relative calls to the same setter and the widget construction in between.
# Keep all three guest pointers in the unused tail of the localized PNUI page.
STATUS_ROWS = bytes.fromhex(
    "0510a0e1 52ffffeb 94a09fe5 000054e3 0600000a 0800a0e1 "
    "39ffffeb 000050e3 0200000a 0410a0e1 49ffffeb"
)


def _bind_status(image: bytearray, cx: bool) -> None:
    # BL offsets and the LDR displacement change with the literal pool.
    # Identify the row by its argument moves, then resolve actual call
    # targets below. The same pair of calls must build both native rows.
    rows = STATUS_ROWS
    anchor = rows[12:24]
    positions = []
    at = image.find(anchor)
    while at >= 0:
        start = at - 12
        if (
            start >= 272
            and not start & 3
            and image[start : start + 4] == rows[:4]
            and image[start + 9 : start + 12] == rows[9:12]
            and image[start + 28 : start + 40] == rows[28:40]
        ):
            positions.append(start)
        at = image.find(anchor, at + 4)
    if len(positions) != 1:
        raise ValueError("unknown guest Status row layout")
    site = positions[0]

    def native_call(offset: int) -> int:
        if image[offset + 3] != 0xEB:
            raise ValueError("missing native Status call")
        return (
            BASE
            + offset
            + 8
            + int.from_bytes(image[offset : offset + 3], "little", signed=True) * 4
        )

    # Native frame is twelve bytes. Only [sp] is used by the two formatters.
    # Retain the same free-byte sample used to create the unmodified guest row.
    frame = bytes.fromhex("f0452de9 0cd04de2 0080a0e1")
    saved = bytes.fromhex("011ca0e3 0040a0e1 0100a0e3")
    if (
        image[site - 272 : site - 260] != frame
        or image[site - 248 : site - 236] != saved
        or native_call(site - 12) != native_call(site + 24)
        or native_call(site + 4) != native_call(site + 40)
    ):
        raise ValueError("unknown native Status arguments")
    table = PNUI[cx] - BASE + 4096 - 12
    if any(image[table : table + 12]):
        raise ValueError("no room for native Status imports")
    struct.pack_into(
        "<3I", image, table, native_call(site - 252), native_call(site + 24), native_call(site + 4)
    )
    entry = STORAGE[cx][0]
    for offset, hook in ((site, entry), (site + 40, entry + 20), (site - 244, entry + 40)):
        struct.pack_into("<I", image, offset, branch(BASE + offset, hook, True))


def bind_edition(image: bytearray, cx: bool, os_id: int) -> None:
    """Reuse the unused static version field, separate from the live board label."""
    at = PNUI[cx] - BASE
    start, end = struct.unpack_from("<HH", image, at + 20)
    edition = os_id >> 24
    if edition not in (0x1D, 0x1E, 0x1F) or end - start != 18 or end > 4096:
        raise ValueError("invalid About edition or field")
    _bind_status(image, cx)
    from guest_ndless import edition_name

    label = " " + edition_name(edition)
    image[at + start : at + end] = label.encode("utf-16-le").ljust(end - start, b"\0")


def about_imports(out: Path, cx: bool, pointers: list[int], branches: list[int]) -> None:
    """Replace stale About offsets using the linked ARM calls and Thumb veneers."""
    start, end = REGIONS[cx]
    for group in (pointers, branches):
        group[:] = [i for i in group if not start <= BASE + i < end]
    path = out / ("about-noncas.elf" if cx else "about-cas.elf")
    with path.open("rb") as stream:
        elf = ELFFile(stream)
        rel = elf.get_section_by_name(".rel.text")
        table = elf.get_section_by_name(".symtab")
        text = elf.get_section_by_name(".text").data()
        for entry in rel.iter_relocations():
            symbol = table.get_symbol(entry["r_info_sym"])
            target = int(symbol["st_value"])
            if not BASE <= target < 0x114F9000:
                continue
            pc = int(entry["r_offset"])
            kind = entry["r_info_type"]
            if kind in (28, 29):  # R_ARM_CALL or R_ARM_JUMP24
                branches.append(pc - BASE)
            elif kind == 10:  # R_ARM_THM_CALL via interworking stub
                (veneer,) = table.get_symbol_by_name(f"__{symbol.name}_from_thumb")
                literal = (int(veneer["st_value"]) & ~1) + int(veneer["st_size"]) - 4
                if struct.unpack_from("<I", text, literal - start)[0] != target:
                    raise ValueError(f"unexpected About veneer for {symbol.name}")
                if literal - BASE not in pointers:
                    pointers.append(literal - BASE)
            else:
                raise ValueError(f"unexpected About import {symbol.name} at {pc:#x}")
