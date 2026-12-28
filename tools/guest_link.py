"""Resolve OS references at package build time, independent of the stock ABI."""

import json
import struct
from pathlib import Path

from cx_guest.board_flags import END, START, product_reads, read_field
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
) -> None:
    """Bind the same product reads to a board-specific code reservation."""
    out[start - BASE : end - BASE] = bytes(end - start)
    sites = product_reads(raw)
    slot = start
    for pc, rd in sites:
        code = read_field(slot, rd, pc + 4, cm=cm)
        if debug_descriptor is not None:
            # Match the descriptor used by the system UI and the direct
            # field consumed by applications. Retain all other board flags.
            ins = list(struct.unpack("<7I", code))
            ins[0] += 4
            ins.insert(4, 0xE3800001 | (rd << 16) | (rd << 12))
            ins[6] = branch(slot + 24, pc + 4)
            code = struct.pack("<8I", *ins)
        out[slot - BASE : slot - BASE + len(code)] = code
        _put(out, pc, branch(pc, slot))
        slot += len(code)
    if debug_descriptor is not None:
        # Development virtual board. The guest sees its own edition in the
        # device descriptor. Leave the physical serial and the PNPI untouched.
        pc = debug_descriptor
        if _word(raw, pc) != 0xE5C63000:
            raise ValueError("unrecognized board descriptor")
        _put(out, pc, branch(pc, slot))
        struct.pack_into(
            "<3I",
            out,
            slot - BASE,
            0xE3833001,
            _word(raw, pc),
            branch(slot + 8, pc + 4),
        )
        slot += 12
    if slot > end or not sites:
        raise ValueError("guest board adapter exceeds slot")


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
    # Reading exports needs only the OS map. Private device builders are
    # needed when assembling an actual 64 MiB guest.
    from cx_guest.diagnostics import bind_stage_tags
    from cx_guest.display import DISPLAY, LIMIT, link_display
    from guest_about import about_imports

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
    surface_shift = 0x300000 if cas else 0
    entry = _word(raw, BASE + 32)
    bss = _word(raw, entry - 0x90)
    kernel = _word(raw, entry - 12)
    if (
        len(template) != _TOP - BASE
        or len(raw) > _DISPLAY - BASE
        or kernel - bss not in (0xD0058, 0xD0060)
    ):
        raise ValueError(f"invalid RAM layout for {stem}")

    def move(pc: int) -> int:
        if pc >= _DISPLAY:
            return pc + (surface_shift if pc < 0x11500000 else 0)
        try:
            return symbols[imports[pc]]
        except KeyError as error:
            raise ValueError(f"unbound CX guest import {pc:#x} in {stem}") from error

    out = bytearray((_CAS_TOP if cas else _TOP) - BASE)
    out[: len(raw)] = raw
    out[_EXTENSION - BASE : _TOP - BASE] = template[_EXTENSION - BASE :]
    start = move(_SURFACE) - BASE
    out[start : start + 8192] = template[_SURFACE - BASE : _SURFACE - BASE + 8192]
    if cas:
        # The file is installed under its original name in the per-record REL volume.
        out[_EXTENSION - BASE :] = out[_EXTENSION - BASE :].replace(
            b"phoe-os.tco2", b"phoe-os.tcc2"
        )
    for pos, (before, value) in enumerate(
        zip(memoryview(original).cast("I"), memoryview(template).cast("I"), strict=False)
    ):
        if value == before:
            continue
        pc = BASE + pos * 4
        if 0x108CFB60 <= pc <= 0x10990170:
            continue  # Individual board reads are linked below from this OS.
        loc = move(pc)
        actual = _word(raw, loc)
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

    # The display is linked from source for every guest. Discard stale
    # literal offsets in older private maps, even when the object changes size.
    def legacy_sites(group: str) -> list[int]:
        return [i for i in operations[group] if not DISPLAY <= BASE + i < LIMIT]

    for i in legacy_sites("surfaces"):
        _put(out, move(BASE + i), _word(template, BASE + i) + surface_shift)
    for i in legacy_sites("pointers"):
        _put(out, move(BASE + i), move(_word(template, BASE + i)))
    for i in legacy_sites("jumps"):
        w = _word(template, BASE + i)
        _put(out, BASE + i, _redirect(w, BASE + i, move(_dest(w, BASE + i))))
    link_display(out, work, move)
    bind_stage_tags(out, os_id)
    bind_board(
        out,
        raw,
        START,
        END,
        debug_descriptor=move(0x100071D0) if cas and debug_allow_cas else None,
    )
    return bytes(out)
