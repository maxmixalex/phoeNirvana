"""Exercise the shipped PNOS + host/guest PNRT panels.

Run python tools/check_storage_panels.py BUILD INPUTS.
The real native Status call frame formats both values. Only external allocation,
translation, rendering and storage/identity data sources are modeled here.
"""

from __future__ import annotations

import argparse
import io
import struct
import zipfile
from pathlib import Path

import boot_disk39 as disk
import unicorn as uc
from boot_package import ENTRY, OS, PROFILE, guest_directory, unpack
from check_guest_identity import _record
from cx_guest.boot import BASE
from guest_about import IDENTITY, PANEL_POINTER, PNUI, STATUS_ROWS, UI
from guest_link import load_symbols
from guest_ndless import R2023, phase_offset
from pnos_resources import expand as expand_manifest
from unicorn import arm_const as arm

MIB = 1 << 20
VOLUME = 0x1153BF80
LOCALE = 0x11F00000
END = 0x11F01000
PARENT = 0x7BBB
STACK = 0x1800F000


def templates(pnos: bytes, language: str) -> dict[int, str]:
    """Read the actual guest templates. Native formatting inserts units here."""
    pos, size = OS.unpack_from(pnos)[4:6]
    body = expand_manifest(pnos[pos : pos + size])
    tag, count, _ = disk.HEADER.unpack_from(body)
    assert tag == disk.MAGIC
    end = disk.HEADER.size + count * disk.ENTRY.size
    source = next(
        (offset, n)
        for kind, n, offset, *_ in disk.ENTRY.iter_unpack(body[disk.HEADER.size : end])
        if kind == disk.EMBED
    )
    start = end + source[0]
    with zipfile.ZipFile(io.BytesIO(body[start : start + source[1]])) as archive:
        raw = archive.read(f"phoenix/syst/locales/{language}/strings.res")
    index = 8
    values = {}
    for i in range(0x260):
        n = struct.unpack_from("<I", raw, index)[0]
        index += 4
        if i >= 0x160:
            values[i] = raw[index : index + n].decode().replace("%ls", "%s")
        index += n
    return values


def profile(files: Path, key: int, digest: bytes, family: int) -> bytes:
    catalog = (files / "runtime" / "guest.pnrt.tns").read_bytes()
    length, _ = guest_directory(catalog)
    matches = []
    for ident, addr, _, _ in ENTRY.iter_unpack(catalog[8 : length - 8]):
        if ident == key:
            layout, original, name = PROFILE.unpack_from(catalog, addr - PROFILE.size)
            if original == digest and layout == family:
                matches.append(name)
    assert len(matches) == 1
    return bytes(matches[0])


def run(
    files: Path,
    inputs: Path,
    package: Path,
    family: int,
    verbose: bool = False,
) -> list[str]:
    pnos = package.read_bytes()
    header = OS.unpack_from(pnos)
    key, digest = header[1], header[-2]
    labels = templates(pnos, "en")
    # The resource IDs moved several times between 5.0 and 6.4.
    (capacity,) = (i for i, label in labels.items() if label == "Storage Capacity: %s MB")
    (space,) = (i for i, label in labels.items() if label == "Storage Available: %s MB")
    name = package.name.removesuffix(".pnos.tns")
    version = name.removesuffix("-cas").removesuffix("-exact")
    from guest_ndless import edition_name

    edition = edition_name(key >> 24)
    label = profile(files, key, digest, family)
    major, minor, patch, build = map(int, version.split("."))
    version_word = (major << 24) | ((minor * 10 + patch) << 16) | build
    no_ndless = version not in R2023
    assert (
        label[26] == int(no_ndless) and label.partition(b"\0")[0].decode() == f"{version} {edition}"
    )
    symbols = load_symbols(inputs / "relocations", name, key, digest)
    image = unpack(files, package.resolve(), family=family)
    cx = family == 1
    # Locate the modified method independently of the linker's row search.
    frame = bytes.fromhex("f0452de9 0cd04de2 0080a0e1")
    start = image.index(frame) + 272
    assert image[start + 12 : start + 24] == STATUS_ROWS[12:24]
    assert image[start + 28 : start + 40] == STATUS_ROWS[28:40]
    site = start + BASE
    page = PNUI[cx]
    native_free, new, setter = struct.unpack_from("<3I", image, page - BASE + 4084)

    def call_target(relative: int) -> int:
        pc = site + relative
        ins = image[pc - BASE : pc - BASE + 4]
        assert ins[3] == 0xEB, (name, hex(pc), ins)
        return pc + 8 + 4 * int.from_bytes(ins[:3], "little", signed=True)

    assert native_free == call_target(-252)
    assert new == call_target(-12) == call_target(24)
    assert setter == call_target(4)
    total, alloc, fmt, lookup, release = map(call_target, (-260, -236, -184, -96, 60))
    lang = symbols[0x10061C3C]
    native_version, gc, width, dialog, focus, show, close = (
        symbols[UI[k][0]]
        for k in (
            "pn_native_version",
            "png_gc",
            "png_width",
            "png_create_message",
            "png_dialog_focus",
            "png_dialog_run",
            "png_dialog_close",
        )
    )
    window, root, body, pane, ok = (0x18004000 + 512 * i for i in range(5))
    cpu = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_ARM)
    cpu.ctl_set_cpu_model(arm.UC_CPU_ARM_926)
    cpu.mem_map(BASE, 32 * MIB)
    cpu.mem_write(BASE, image)
    cpu.mem_map(0x18000000, 0x10000)

    def read(ptr: int) -> int:
        return int.from_bytes(cpu.mem_read(ptr, 4), "little")

    def put(ptr: int, value: int) -> None:
        cpu.mem_write(ptr, struct.pack("<I", value))

    def text(ptr: int) -> str:
        return bytes(cpu.mem_read(ptr, 1024)).decode("utf-16-le", "replace").partition("\0")[0]

    def string(ptr: int, value: str) -> None:
        cpu.mem_write(ptr, (value + "\0").encode("utf-16-le"))

    phase = BASE + phase_offset(image, cx)
    assert read(phase) == (6 if no_ndless else 0), read(phase)
    if not no_ndless:
        put(phase, 4)
    put(read(page + 12), 32 << 9)
    if cx:
        cpu.mem_write(IDENTITY[cx], _record(0x10, 0x103B1860))
    else:
        cpu.mem_write(IDENTITY[cx], _record(0x11, 0x102DC6B0))
    cpu.mem_write(LOCALE, b"en\0")
    pool: set[int] = set()
    rows: list[str] = []
    about: list[str] = []
    queries: list[int] = []
    dialogs: list[int] = []
    guest = 27160576

    def native(u: uc.Uc, pc: int, size: int, data: object) -> None:
        a, b, c, d = (u.reg_read(arm.UC_ARM_REG_R0 + i) for i in range(4))
        result = 0
        if pc == total:
            result = 32 * MIB
        elif pc == native_free:
            queries.append(pc)
            result = guest
        elif pc == alloc:
            assert a * b == 256
            result = 0x18001000 + 512 * len(pool)
            pool.add(result)
            cpu.mem_write(result, bytes(256) + b"ARM!")
        elif pc == lookup:
            assert a in (capacity, space), (hex(a), name)
            result = 0x18003000
            string(result, labels[a])
        elif pc == fmt:
            assert b == 128 and a in pool
            template = text(c)
            if template == "%u.%u":
                value = template % (d, read(u.reg_read(arm.UC_ARM_REG_SP)))
            else:
                assert template in labels.values(), template
                value = template % text(d)
            string(a, value)
            result = len(value)
        elif pc == new:
            assert a == PARENT
            result = 0x400 + len(rows)
        elif pc == setter:
            assert a == 0x400 + len(rows)
            rows.append(text(b))
        elif pc == release:
            pool.remove(a)
            assert cpu.mem_read(a + 256, 4) == b"ARM!"
        elif pc == 0x1171300C:
            put(a, 0x11)
            put(b, 0x120A)
        elif pc == lang:
            result = LOCALE
        elif pc == native_version:
            result = version_word
        elif pc == gc:
            result = 1
        elif pc == width:
            result = 4 * len(text(c))
        elif pc == dialog:
            about.extend(text(c).splitlines())
            # Model the iconless native message tree, not a null dialog.
            # Run the actual root accessor and both sizing routines.
            cpu.mem_write(window, bytes(5 * 512))
            put(window + 0x19C, root)
            put(root + 0x2C, body)
            put(body + 0x2C, pane)
            put(pane + 0x40, 0x15FBC)
            put(read(u.reg_read(arm.UC_ARM_REG_SP) + 4), ok)
            result = window
        elif pc in (focus, show, close):
            assert a == window
            dialogs.append(pc)
            if pc == focus:
                assert b == pane
            elif pc == show:
                assert b == 1
                # Native TextPane minimum is the full paragraph by default.
                # Leave a separate button row even at the larger font setting.
                for offset in (0x68, 0x70):
                    rw, rh = struct.unpack("<2I", cpu.mem_read(root + offset, 8))
                    pw, ph = struct.unpack("<2I", cpu.mem_read(pane + offset, 8))
                    assert (rw, rh) == (318, 212)
                    assert (pw, ph) == (rw - 10, rh - 40)
        else:
            raise AssertionError(hex(pc))
        u.reg_write(arm.UC_ARM_REG_R0, result)
        u.reg_write(arm.UC_ARM_REG_PC, u.reg_read(arm.UC_ARM_REG_LR))

    for address in {
        0x1171300C,
        total,
        native_free,
        alloc,
        fmt,
        lookup,
        new,
        setter,
        release,
        lang,
        native_version,
        gc,
        width,
        dialog,
        focus,
        show,
        close,
    }:
        cpu.hook_add(uc.UC_HOOK_CODE, native, begin=address, end=address)

    def invoke(address: int) -> None:
        cpu.reg_write(arm.UC_ARM_REG_R0, PARENT)
        cpu.reg_write(arm.UC_ARM_REG_LR, END)
        cpu.reg_write(arm.UC_ARM_REG_SP, STACK)
        try:
            cpu.emu_start(address, END, count=90000)
        except Exception:
            print(name, family, hex(address), hex(cpu.reg_read(arm.UC_ARM_REG_PC)), flush=True)
            raise
        assert cpu.reg_read(arm.UC_ARM_REG_PC) == END and cpu.reg_read(arm.UC_ARM_REG_SP) == STACK

    errors = []
    for sparse, host, available, host_amount in [
        (True, 46473216, "25.90", "44.32"),
        (True, MIB // 2, "0.50", "0.50"),
        (False, MIB // 2, "", "0.50"),
    ]:
        cpu.mem_write(
            VOLUME,
            struct.pack("<5I", sparse, (26 if sparse else 32) * MIB, host, 96 * MIB, 0),
        )
        rows.clear()
        queries.clear()
        about.clear()
        dialogs.clear()
        invoke(site - 272)
        assert not pool and queries == [native_free]
        invoke(read(PANEL_POINTER[cx]))
        assert dialogs == [focus, show, close]
        assert queries == [native_free, native_free]
        if verbose:
            print(name, family, rows, about, flush=True)
        suffix = " (Sparse)" if sparse else ""
        expected = [
            "Storage Capacity: 32.0 MB" + suffix,
            "Storage Available: 25.9 MB",
        ]
        if sparse:
            number = "25.9" if host >= 27160576 else available
            expected.append(f"Sparse Disk Available: {number} MB")
        expected.append(f"Host Disk Available: {host_amount} MB")
        if rows != expected:
            errors.append(f"Status {rows} expected {expected}")
        assert about[2].endswith(f"{version} {edition}"), about
        assert about[4].endswith("32 MiB" + suffix) and about[5].endswith("25.90 MiB"), about
        if sparse:
            assert about[6] == f"Sparse Disk Available: {available} MiB", about
        assert about[6 + sparse] == f"Host Disk Available: {host_amount} MiB", about
        ndless = about[7 + sparse]
        assert ndless == ("Ndless: N/A" if no_ndless else "Ndless: On"), about
        assert about[1] == ("Host OS: 4.5.0.1180" if cx else "Host OS: 3.1.0.392"), about
    # French is the one locale where the native Status unit is Mo.
    labels = templates(pnos, "fr")
    cpu.mem_write(LOCALE, b"fr\0")
    cpu.mem_write(VOLUME, struct.pack("<5I", 1, 26 * MIB, 46473216, 96 * MIB, 0))
    rows.clear()
    queries.clear()
    invoke(site - 272)
    assert not pool and queries == [native_free]
    if verbose:
        print(name, family, rows, flush=True)
    assert rows[0] == (labels[capacity] % "32.0") + " (Dynamique)", rows
    assert rows[1] == labels[space] % "25.9", rows
    assert len(rows) == 4 and rows[2].split()[-2:] == ["25.9", "Mo"], rows
    assert rows[3].split()[-2:] == ["44.32", "Mo"], rows
    # Width metrics in the model do not represent CJK font advances. Verify
    # the actual native text, especially the gap before each value.
    for locale, host_label, sep in (
        ("zh_CN", "宿主系统", "\uff1a "),
        ("zh_TW", "宿主系統", "\uff1a "),
        ("fr", "", "\u00a0: "),
    ):
        cpu.mem_write(LOCALE, locale.encode() + b"\0")
        about.clear()
        dialogs.clear()
        invoke(read(PANEL_POINTER[cx]))
        assert dialogs == [focus, show, close]
        assert about[1].startswith(host_label)
        assert all(
            sep in line and not line.partition(sep)[2].startswith(" ") for line in about[:10]
        ), (locale, about)
        if verbose:
            print(locale, about, flush=True)
    print(name, "CX" if cx else "CM", ndless, "OK" if not errors else errors[0], flush=True)
    return errors


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out", type=Path)
    parser.add_argument("inputs", type=Path)
    parser.add_argument("--pattern", default="*.pnos.tns")
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args()
    files = args.out / "files"
    paths = sorted((files / "os").glob(args.pattern))
    assert paths
    failures = []
    for package in paths:
        for family in (1, 2):
            failures.extend(run(files, args.inputs, package, family, args.verbose))
    assert not failures, f"{len(failures)} incorrect panels"
