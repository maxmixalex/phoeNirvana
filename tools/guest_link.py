"""Resolve OS references at package build time, independent of the stock ABI."""

import json
import struct
from collections.abc import Iterator
from pathlib import Path

from cx_guest.board_flags import DESCRIPTOR, END, EXACT, START, product_reads, read_field
from cx_guest.boot import BASE, branch

_DISPLAY = 0x11490000
_SURFACE = 0x114FE000
_EXTENSION = 0x11530000
_TOP = 0x11700000
_CAS_TOP = 0x11800000
_WORD = struct.Struct("<I")


def load_symbols(maps: Path, stem: str, key: int, identity: bytes) -> dict[int, int]:
    """The guest exports one exact symbol table for every memory layout.

    Symbol IDs use the addresses in the reference guest as stable names.
    They are never dereferenced. The input is keyed to the original OS bytes
    and is consumed once by the desktop linker, outside the boot path.
    """
    data = json.loads((maps / (stem + ".json")).read_bytes())
    if data["key"] != key or data["digest"] != identity.hex():
        raise ValueError(f"wrong symbol table for {stem}")
    symbols = {int(k): int(v) for k, v in data["symbols"].items()}
    if not symbols or not all(BASE <= pc < 0x114F9000 for pc in symbols.values()):
        raise ValueError(f"invalid guest export in {stem}")
    return symbols


def _word(data: bytes | bytearray, pc: int) -> int:
    return int(_WORD.unpack_from(data, pc - BASE)[0])


def verify_layout(raw: bytes, symbols: dict[int, int], stem: str) -> None:
    """Match the stock reset block to the imported kernel objects, not a release list."""
    entry = _word(raw, BASE + 32)
    if entry != symbols[0x1042AEE0] or not BASE + 0x90 <= entry < BASE + len(raw):
        raise ValueError(f"invalid guest reset entry for {stem}")
    bss = _word(raw, entry - 0x90)
    current = _word(raw, entry - 12)
    end = _word(raw, entry - 80)
    if (
        bss != BASE + ((len(raw) + 1023) & -1024)
        or current != symbols[0x1149A060]
        or end != symbols[0x114F8668]
        or not bss < current < end <= 0x114F9000
        or symbols[0x1149A068] != current + 8
        or symbols[0x114AEC90] != current + 0x14C30
    ):
        raise ValueError(f"kernel objects do not match the stock layout for {stem}")


def _put(data: bytearray, pc: int, value: int) -> None:
    _WORD.pack_into(data, pc - BASE, value)


def _dest(word: int, pc: int) -> int:
    return (((word & 0xFFFFFF) ^ 0x800000) - 0x800000) * 4 + pc + 8


def _redirect(word: int, pc: int, dest: int) -> int:
    return word & 0xFF000000 | (int(branch(pc, dest)) & 0xFFFFFF)


def bind_board(
    out: bytearray,
    raw: bytes,
    start: int,
    end: int,
    *,
    cm: bool = False,
    debug_descriptor: int | None = None,
    exact_descriptor: int | None = None,
    descriptor_only: bool = False,
) -> None:
    """Bind the same product reads to a board-specific code reservation."""
    out[start - BASE : end - BASE] = bytes(end - start)
    sites = product_reads(raw)
    if debug_descriptor is not None and exact_descriptor is not None:
        raise ValueError("conflicting arithmetic descriptors")
    descriptor = exact_descriptor if exact_descriptor is not None else debug_descriptor
    extra = EXACT if exact_descriptor is not None else int(debug_descriptor is not None)
    slot = start
    for pc, rd in sites:
        code = read_field(slot, rd, pc + 4, cm=cm, extra=extra)
        out[slot - BASE : slot - BASE + len(code)] = code
        _put(out, pc, branch(pc, slot))
        slot += len(code)
    if descriptor is not None:
        # Expose the same virtual model to both the class descriptor and
        # field readers. Never alter the two serial words or the PNPI.
        pc = descriptor
        if _word(raw, pc) != 0xE5C63000:
            raise ValueError("unrecognized board descriptor")
        _put(out, pc, branch(pc, slot))
        struct.pack_into(
            "<3I",
            out,
            slot - BASE,
            0xE3833000 | extra,
            _word(raw, pc),
            branch(slot + 8, pc + 4),
        )
        slot += 12
    if slot > end or (not sites and not descriptor_only):
        raise ValueError("guest board adapter exceeds slot")


def changed_words(original: bytes, template: bytes) -> Iterator[tuple[int, int, int]]:
    """The original and template have identical text on most pages."""
    source = memoryview(original).cast("I")
    target = memoryview(template).cast("I")
    count = min(len(source), len(target))
    for start in range(0, count, 1024):
        end = min(count, start + 1024)
        if original[start * 4 : end * 4] == template[start * 4 : end * 4]:
            continue
        for pos in range(start, end):
            if source[pos] != target[pos]:
                yield pos, source[pos], target[pos]


def derive(
    template: bytes,
    original: bytes,
    raw: bytes,
    maps: Path,
    stem: str,
    *,
    work: Path,
    os_id: int,
    symbols: dict[int, int],
    debug_allow_cas: bool,
    welcome: bytes | None = None,
) -> bytes:
    """Link a guest on the 64 MiB layout. No runtime scan or per-device tables."""
    # Loading a symbol table does not require the desktop device builders.
    from cx_guest.diagnostics import bind_stage_tags
    from cx_guest.display import DISPLAY, LIMIT, link_display
    from cx_guest.splash import ANIMATION_END
    from cx_guest.splash import BASE as SPLASH
    from guest_about import about_imports
    from guest_touch51 import SKIP, bind_early
    from guest_writer import bind_writer, matches

    version = stem.removesuffix("-cas").removesuffix("-exact")
    early_panel = version.startswith(("5.0.", "5.1.0."))
    before_python = version.startswith(("5.0.", "5.1."))
    legacy_writer = before_python or version == "5.2.0.771"

    operations = json.loads((maps / "cx.json").read_text())
    about_imports(work, True, operations["pointers"], operations["jumps"])
    if welcome is not None:
        if len(welcome) != 0x5000:
            raise ValueError("unexpected Welcome size")
        if any(off >= 0x16FB000 for off in operations["pointers"]):
            raise ValueError("prelinked Welcome must not receive literal rewrites")
        template = template[:0x16FB000] + welcome
    imports = {int(pc): int(symbol) for pc, symbol in operations["imports"].items()}
    cas = stem.endswith("-cas")
    exact = stem.endswith("-exact")
    if exact != (os_id >> 24 == 0x1F):
        raise ValueError("inconsistent Exact guest identifier")
    # Keep display surfaces clear of the larger Exact kernel. This does
    # not opt the board into CAS behaviour.
    surface_shift = 0x300000 if cas or exact else 0
    verify_layout(raw, symbols, stem)
    if len(template) != _TOP - BASE or len(raw) > _DISPLAY - BASE:
        raise ValueError(f"invalid RAM layout for {stem}")

    def move(pc: int) -> int:
        if pc >= _DISPLAY:
            return pc + (surface_shift if pc < 0x11500000 else 0)
        try:
            return symbols[imports[pc]]
        except KeyError as error:
            raise ValueError(f"unbound CX guest import {pc:#x} in {stem}") from error

    out = bytearray((_CAS_TOP if surface_shift else _TOP) - BASE)
    out[: len(raw)] = raw
    out[_EXTENSION - BASE : _TOP - BASE] = template[_EXTENSION - BASE :]
    start = move(_SURFACE) - BASE
    out[start : start + 8192] = template[_SURFACE - BASE : _SURFACE - BASE + 8192]
    if cas or exact:
        # The file is installed under its original name in the per-record REL volume.
        out[_EXTENSION - BASE :] = out[_EXTENSION - BASE :].replace(
            b"phoe-os.tco2", b"phoe-os.tct2" if exact else b"phoe-os.tcc2"
        )
    for pos, before, value in changed_words(original, template):
        pc = BASE + pos * 4
        if 0x108CFB60 <= pc <= 0x10990170:
            continue  # Individual board reads are linked below from this OS.
        if early_panel and imports.get(pc) in SKIP:
            continue
        if before_python and imports.get(pc) == 0x10366BC4:
            continue
        loc = move(pc)
        actual = _word(raw, loc)
        if legacy_writer and matches(imports.get(pc), before, actual):
            before = actual
        if actual != before and not (
            ((actual ^ before) & 0xFF000000 == 0 and before & 0x0E000000 == 0x0A000000)
            or (BASE <= before < _TOP and BASE <= actual < _TOP)
        ):
            raise ValueError(f"unmatched guest site {stem} {pc:#x}")
        if 0x10AD3F9C <= pc < 0x10AD4314:
            pass  # Lua resource, not an instruction stream.
        elif value & 0xE000000 == 0xA000000 and BASE < _dest(value, pc) < _TOP:
            value = _redirect(value, loc, move(_dest(value, pc)))
        elif value == 0x11366E30 or value == 0x10075470:
            value = move(value)
        elif pc == 0x10429E70:
            value = BASE + len(out)
        _put(out, loc, value)

    # Both display objects are linked from source. Old maps included a word
    # of logo RLE that happened to resemble a guest pointer. Never apply
    # a legacy relocation to these objects, even if their layout changes.
    def legacy_sites(group: str) -> list[int]:
        return [
            i
            for i in operations[group]
            if not (DISPLAY <= BASE + i < LIMIT or SPLASH <= BASE + i < ANIMATION_END)
        ]

    for i in legacy_sites("surfaces"):
        _put(out, move(BASE + i), _word(template, BASE + i) + surface_shift)
    for i in legacy_sites("pointers"):
        literal = _word(template, BASE + i)
        if BASE + i in (0x116E0AE0, 0x116E0C50):
            # Two startup loads use a biased pointer to FS_READY_BITS.
            # Other loads of the same number reference LOG_STREAM, which
            # is not at a constant displacement on older kernels.
            if literal != 0x113EFFFF:
                raise ValueError("unexpected recovery event literal")
            target = symbols[0x11458C18] + 0xBEF
        else:
            target = move(literal)
        _put(out, move(BASE + i), target)
    for i in legacy_sites("jumps"):
        w = _word(template, BASE + i)
        _put(out, BASE + i, _redirect(w, BASE + i, move(_dest(w, BASE + i))))
    link_display(out, work, move, font=work / "cm/pn_boot_font.private.h")
    bind_stage_tags(out, os_id)
    bind_board(
        out,
        raw,
        START,
        END,
        debug_descriptor=move(DESCRIPTOR) if cas and debug_allow_cas else None,
        exact_descriptor=move(DESCRIPTOR) if exact else None,
        descriptor_only=stem == "5.0.0.1509-cas",
    )
    if early_panel:
        bind_early(out, symbols, END)
    bind_writer(out, symbols)
    return bytes(out)
