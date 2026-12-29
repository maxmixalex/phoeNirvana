"""Build a single handheld folder. Generated assets and ROM inputs stay private."""

import argparse
import json
import os
import shutil
import struct
import subprocess
from pathlib import Path
from typing import NamedTuple
from zlib import crc32

from boot_disk39 import install_manifest
from boot_layers import BLOCK, CM, CX, apply, digest, encode_os, expand, runtime
from guest_ndless import bind_ndless, profile_label
from resident_fast import install_cm_poll, install_resident_fast
from resident_pages import private_pages
from vbf_regions import install_regions

ROOT = Path(__file__).resolve().parents[1]
OS = struct.Struct("<8s8I32s52xI")
ENTRY = struct.Struct("<4I")
PROFILE = struct.Struct("<I32s28s")
HOST_TAG = b"PNHOST02"
GUEST_TAG = b"PNGUES05"
LARGE_GUEST_TAG = b"PNGUES06"
COMPACT_TAG = b"PNGUES07"
LINK_TAG = b"PNLINK01"
FILE_LIMIT = 512 * 1024
LINK = struct.Struct("<4I")
ROW_SIZE = 4 + PROFILE.size + 128 + 12 + LINK.size
# Physical offsets of the common prefix and compressed suffix, and the
# compressed suffix length. Profiles and PNCZ headers retain their positions.
SPANS = struct.Struct("<III")
HOST_SLOTS = 12
SMALL_SLOTS = 32
RUNTIME_SLOTS = 3 * SMALL_SLOTS
INDEX_BYTES = 16 + HOST_SLOTS * ENTRY.size
GUEST_BYTES = 16 + SMALL_SLOTS * ENTRY.size
LARGE_GUEST_BYTES = 16 + RUNTIME_SLOTS * ENTRY.size


class Binding(NamedTuple):
    """One guest on one memory layout. The host stream is shared by family."""

    family: int
    version: str
    path: Path
    header: bytes
    prefix: bytes
    host: bytes
    suffix: bytes


def pnos(key: int, main: bytes, undo: bytes, identity: bytes, files: bytes, mask: int) -> bytes:
    offset = OS.size + len(main) + len(undo)
    header = OS.pack(
        b"PNOS0001",
        key,
        len(main),
        len(undo),
        offset,
        len(files),
        mask,
        len(files),
        crc32(files),
        identity,
        0,
    )
    return header[:-4] + struct.pack("<I", crc32(header[:-4])) + main + undo + files


def split(tail: bytes) -> tuple[bytes, bytes, bytes]:
    parts = []
    for _ in range(3):
        _, a, b = BLOCK.unpack_from(tail)
        length = BLOCK.size + a + b
        parts.append(tail[:length])
        tail = tail[length:]
    if tail:
        raise ValueError("unexpected trailing stream")
    return parts[0], parts[1], parts[2]


def bundle(
    tag: bytes,
    rows: list[tuple[int, bytes, int]],
    profiles: list[bytes] | None = None,
    *,
    debug_allow_cas: bool = False,
) -> bytes:
    """Index residents by memory family, and guest overlays by (OS, family)."""
    size = INDEX_BYTES if tag == HOST_TAG else GUEST_BYTES
    if not 1 <= len(rows) <= (HOST_SLOTS if tag == HOST_TAG else RUNTIME_SLOTS):
        raise ValueError("runtime index overflow")
    if profiles is None:
        if tag != HOST_TAG:
            raise ValueError("expected a host directory")
    elif tag != GUEST_TAG or len(profiles) != len(rows):
        raise ValueError("expected one profile for each guest slot")
    elif len(rows) > SMALL_SLOTS:
        # Retain byte-identical PNGUES05 for every catalog that fits W60.
        tag, size = LARGE_GUEST_TAG, LARGE_GUEST_BYTES
    data = bytearray()
    index = bytearray(tag)
    seen = set()
    shared: dict[bytes, int] = {}

    def intern(blob: bytes) -> int:
        if blob not in shared:
            shared[blob] = size + len(data)
            data.extend(blob)
        return shared[blob]

    for slot, (key, body, split_at) in enumerate(rows):
        logical = len(body)
        if profiles is None:
            family = key
            if split_at:
                raise ValueError("a resident must be one stream")
        else:
            profile = profiles[slot]
            family, _, label = PROFILE.unpack(profile)
            if not label[0] or label[-1] or not 0 < split_at < len(body) - 128:
                raise ValueError("invalid guest runtime")
            prefix = body[128 : 128 + split_at]
            suffix = body[128 + split_at :]
            # Only complete LZMA blocks have a shareable middle. The 12-byte
            # block header includes the per-guest edit length and stays local.
            packed = BLOCK.unpack_from(suffix)[1] if len(suffix) >= BLOCK.size else 0
            if packed > len(suffix) - BLOCK.size:
                packed = 0
            start = BLOCK.size if packed else 0
            spans = SPANS.pack(intern(prefix), intern(suffix[start : start + packed]), packed)
            body = body[:128] + spans + suffix[:start] + suffix[start + packed :]
            # Bind the small descriptor to the chosen stream. The packed data
            # already has its own checksum, so do not scan that stream twice.
            checksum = crc32(struct.pack("<I", key) + profile + body[: 128 + SPANS.size])
            data.extend(struct.pack("<I", checksum))
            data.extend(profile)
        if not key or family not in (1, 2) or (key, family) in seen:
            raise ValueError("invalid or duplicate runtime binding")
        seen.add((key, family))
        offset = size + len(data)
        if not 0 < logical < 8 << 20 or offset >= 16 << 20:
            raise ValueError("runtime outside launcher bounds")
        index.extend(ENTRY.pack(key, offset, logical, split_at))
        data.extend(body)
    # The host mode advertises storage capabilities, independent of guest builds.
    mode = 1 if tag == HOST_TAG else int(debug_allow_cas)
    index = index.ljust(size - 8, b"\0") + struct.pack("<I", mode)
    return bytes(index + struct.pack("<I", crc32(index)) + data)


def compact_catalog(source: bytes) -> tuple[bytes, bytes]:
    """Lay out the fixed records first. Only a chosen binding needs its edit block."""
    from lz4.block import compress

    size, mode = guest_directory(source)
    records = []
    by_family: dict[int, list[bytes]] = {}
    for key, pos, length, cut in ENTRY.iter_unpack(source[8 : size - 8]):
        if not key:
            continue
        family, _, _ = PROFILE.unpack_from(source, pos - PROFILE.size)
        a, b, packed = SPANS.unpack_from(source, pos + 128)
        local = pos + 128 + SPANS.size
        edits = source[local : local + length - 128 - cut - packed]
        if not 0 < len(edits) <= 65535:
            raise ValueError("guest edit block outside handheld bounds")
        by_family.setdefault(family, []).append(edits)
        records.append((key, pos, length, cut, family, a, b, packed, edits))

    def encode(block: bytes, base: bytes) -> bytes:
        return bytes(
            compress(block, mode="high_compression", compression=11, store_size=False, dict=base)
        )

    # A dictionary is one real edit block. Choose a representative by total
    # encoded size, with no release names, board IDs or order dependencies.
    anchors: dict[int, bytes] = {}
    for family, blocks in by_family.items():
        anchors[family] = min(
            sorted(set(blocks)),
            key=lambda d: len(d) + sum(len(encode(x, d)) for x in blocks if x != d),
        )
    links = bytearray(LINK_TAG)
    directory = bytearray(COMPACT_TAG)
    rows = bytearray()
    pool = bytearray()
    base = LARGE_GUEST_BYTES + ROW_SIZE * len(records)
    offsets: dict[bytes, int] = {}

    def intern(data: bytes) -> int:
        if data not in offsets:
            offsets[data] = base + len(pool)
            pool.extend(data)
        return offsets[data]

    for key, pos, length, cut, family, a, b, packed, edits in records:
        spans = SPANS.pack(intern(source[a : a + cut]), intern(source[b : b + packed]), packed)
        anchor = anchors[family]
        offset = intern(anchor)
        delta = encode(edits, anchor) if edits != anchor else b""
        if len(delta) > 65535:
            raise ValueError("compressed guest edit block outside handheld bounds")
        # Keep each block within a single file, including after future additions.
        end = (len(links) - 1) // FILE_LIMIT * FILE_LIMIT + FILE_LIMIT
        if len(links) + len(delta) > end:
            links.extend(bytes(end - len(links)))
            links.extend(LINK_TAG)
        link = LINK.pack(offset, len(anchor), len(links) if delta else len(LINK_TAG), len(delta))
        links.extend(delta)
        directory.extend(
            ENTRY.pack(key, LARGE_GUEST_BYTES + len(rows) + 4 + PROFILE.size, length, cut)
        )
        row = source[pos - PROFILE.size : pos + 128] + spans + link
        rows.extend(struct.pack("<I", crc32(struct.pack("<I", key) + row)))
        rows.extend(row)
    directory = directory.ljust(LARGE_GUEST_BYTES - 8, b"\0") + struct.pack("<I", mode)
    directory.extend(struct.pack("<I", crc32(directory)))
    catalog = bytes(directory + rows + pool)
    if len(catalog) > FILE_LIMIT or len(links) > 9 * FILE_LIMIT:
        raise ValueError(f"guest runtime exceeds layout bounds ({len(catalog)}, {len(links)})")
    return catalog, bytes(links)


def decode_edits(guest: bytes, links: bytes, local: int, own: int) -> bytes:
    from lz4.block import decompress

    a, n, b, m = LINK.unpack_from(guest, local)
    bank, offset = divmod(b, FILE_LIMIT)
    if (
        not 0 < own <= 65535
        or not 0 < n <= 65535
        or a < LARGE_GUEST_BYTES
        or a + n > len(guest)
        or bank >= 9
        or offset < len(LINK_TAG)
        or offset + m > FILE_LIMIT
        or m > 65535
        or b + m > len(links)
        or not links.startswith(LINK_TAG, bank * FILE_LIMIT)
    ):
        raise ValueError("invalid runtime links")
    anchor = guest[a : a + n]
    if m:
        try:
            data = bytes(decompress(links[b : b + m], uncompressed_size=own, dict=anchor))
        except RuntimeError as exc:
            raise ValueError("damaged edit block") from exc
    else:
        data = anchor
    if len(data) != own:
        raise ValueError("wrong edit length")
    return data


def guest_directory(data: bytes) -> tuple[int, int]:
    """Return the checked directory length and build mode, excluding any payload."""
    size = {
        GUEST_TAG: GUEST_BYTES,
        LARGE_GUEST_TAG: LARGE_GUEST_BYTES,
        COMPACT_TAG: LARGE_GUEST_BYTES,
    }.get(data[:8])
    if size is None or len(data) < size:
        raise ValueError("guest catalog format mismatch")
    mode, checksum = struct.unpack_from("<II", data, size - 8)
    if mode not in (0, 1) or crc32(data[: size - 4]) != checksum:
        raise ValueError("invalid guest directory")
    return size, mode


def catalog_mode(data: bytes) -> int:
    return guest_directory(data)[1]


def resolve_runtime(
    host: bytes,
    guest: bytes,
    key: int,
    identity: bytes,
    family: int | None = None,
    *,
    links: bytes = b"",
) -> tuple[bytes, bytes, int]:
    """Select the same resident and guest as the handheld, in any directory order."""

    directory_bytes, _ = guest_directory(guest)
    compact = guest.startswith(COMPACT_TAG)
    extra = LINK.size if compact else 0
    if len(host) < INDEX_BYTES or host[:8] != HOST_TAG:
        raise ValueError("invalid runtime directory")
    residents = list(ENTRY.iter_unpack(host[8 : INDEX_BYTES - 8]))
    pairs = []
    for product, pos, length, split_at in ENTRY.iter_unpack(guest[8 : directory_bytes - 8]):
        if not (
            product == key
            and key
            and directory_bytes + 4 + PROFILE.size <= pos < 16 << 20
            and 128 < length < 8 << 20
            and pos + 128 + SPANS.size + extra <= len(guest)
            and 0 < split_at < length - 128
        ):
            continue
        model, build, label = PROFILE.unpack_from(guest, pos - PROFILE.size)
        if model not in (1, 2) or (family is not None and family != model):
            continue
        if build != identity or not label[0] or label[-1]:
            continue
        (expected,) = struct.unpack_from("<I", guest, pos - PROFILE.size - 4)
        if (
            crc32(
                struct.pack("<I", key) + guest[pos - PROFILE.size : pos + 128 + SPANS.size + extra]
            )
            != expected
        ):
            raise ValueError("damaged guest descriptor")
        candidates = [entry for entry in residents if entry[0] == model]
        if len(candidates) != 1:
            continue
        _, start, size, reserved = candidates[0]
        if (
            not reserved
            and INDEX_BYTES <= start < 16 << 20
            and 0 < size < 8 << 20
            and start + size <= len(host)
        ):
            a, b, packed = SPANS.unpack_from(guest, pos + 128)
            local = pos + 128 + SPANS.size
            own = length - 128 - split_at - packed
            lead = BLOCK.size if packed else 0
            if (
                own < lead
                or (not compact and local + own > len(guest))
                or min(a, b) < directory_bytes
                or a + split_at > len(guest)
                or b + packed > len(guest)
            ):
                raise ValueError("invalid shared guest span")
            edits = (
                decode_edits(guest, links, local, own) if compact else guest[local : local + own]
            )
            body = (
                guest[pos : pos + 128]
                + guest[a : a + split_at]
                + edits[:lead]
                + guest[b : b + packed]
                + edits[lead:]
            )
            pairs.append((host[start : start + size], body, split_at))
    if len(pairs) != 1:
        raise ValueError(f"no unique binding for OS {key:#x} and host family {family}")
    return pairs[0]


def cm_sram(cm: Path) -> None:
    commands = json.loads((cm / "sram.json").read_bytes())
    for args in commands:
        cmd = [s.replace("@CM@", str(cm)).replace("@SRC@", str(ROOT)) for s in args]
        # Keep the CM SRAM stack intact. Only the cold Nest path needs the
        # smaller instruction encoding; the common decoder stays in ARM mode.
        if cmd[-1].endswith("/pn_nest_handoff.c.o"):
            cmd = ["-mthumb" if arg == "-marm" else arg for arg in cmd]
        if cmd[-1].endswith(".o"):
            Path(cmd[-1]).parent.mkdir(exist_ok=True, parents=True)
        subprocess.run(cmd, check=True, cwd=cm)


def link_name(bank: int) -> str:
    return f"link{bank + 1}.pnrt.tns" if bank else "links.pnrt.tns"


def read_links(runtime: Path) -> bytes:
    data = bytearray()
    for bank in range(9):
        path = runtime / link_name(bank)
        if bank and not path.exists():
            break
        data.extend(path.read_bytes())
        if len(data) % FILE_LIMIT:
            break
    return bytes(data)


def unpack(files: Path, path: Path, *, family: int | None = None) -> bytes:
    """Reconstruct the shipped image from the same four streams as the SRAM decoder."""
    os_file = (files / "os" / path).read_bytes()
    tag, key, length, *_, identity, _crc = OS.unpack_from(os_file)
    if tag != b"PNOS0001":
        raise ValueError("invalid PNOS")
    runtime = files / "runtime"
    index = (runtime / "guest.pnrt.tns").read_bytes()
    host, guest, split = resolve_runtime(
        (runtime / "host.pnrt.tns").read_bytes(),
        index,
        key,
        identity,
        family,
        links=read_links(runtime) if index.startswith(COMPACT_TAG) else b"",
    )
    if guest[:4] != b"PNCZ" or not 0 < split < len(guest) - 128:
        raise ValueError("invalid guest runtime")
    first = os_file[OS.size : OS.size + length]
    body = bytearray()
    restore = struct.unpack_from("<I", guest, 124)[0]
    if restore:
        from boot_layers import recover

        offset = OS.size + length
        body.extend(recover(first, os_file[offset : offset + OS.unpack_from(os_file)[3]]))
    elif expand(first, body) != len(first):
        raise ValueError("unexpected OS trailer")
    gap = struct.unpack_from("<I", guest, 24)[0]
    if gap > 32 << 20:
        raise ValueError("invalid guest padding")
    body.extend(bytes(gap))
    for part in (
        guest[128 : 128 + split],
        host,
        guest[128 + split :],
    ):
        if expand(part, body) != len(part):
            raise ValueError("unexpected trailing data")
    return bytes(body)


def publish(out: Path, bindings: list[Binding], *, debug_allow_cas: bool = False) -> None:
    """Write independent host and guest catalogs and the desktop resource editor."""
    residents: dict[int, bytes] = {}
    catalog: dict[int, list[str]] = {}
    guests = []
    profiles = []
    for family, version, path, header, prefix, host, suffix in bindings:
        with path.open("rb") as f:
            meta = f.read(OS.size)
        tag, key, *_, identity, checksum = OS.unpack(meta)
        if tag != b"PNOS0001" or crc32(meta[:-4]) != checksum or key >> 24 not in (0x1D, 0x1E):
            raise ValueError(f"invalid PNOS header: {path}")
        item = [version, identity.hex()]
        if catalog.setdefault(key, item) != item:
            raise ValueError(f"conflicting guest identities for OS {key:#x}")
        if residents.setdefault(family, host) != host:
            raise ValueError(f"host stream varies by guest for family {family}")
        if (
            len(header) != 128
            or header[:4] != b"PNCZ"
            or struct.unpack_from("<I", header, 108)[0] != family
        ):
            raise ValueError("runtime header does not match host family")
        label = profile_label(version, key >> 24 == 0x1E)
        profiles.append(PROFILE.pack(family, identity, label))
        guests.append((key, header + prefix + suffix, len(prefix)))
    host_bytes = bundle(HOST_TAG, [(k, v, 0) for k, v in sorted(residents.items())])
    guest_bytes = bundle(GUEST_TAG, guests, profiles, debug_allow_cas=debug_allow_cas)
    template = (ROOT / "tools/pnos/pnos.html").read_text(encoding="utf-8")
    (out / "phoeNirvana.html").write_text(
        template.replace("/* release catalog */{}", json.dumps(catalog)),
        encoding="utf-8",
    )
    runtime_dir = out / "files/runtime"
    runtime_dir.mkdir(parents=True, exist_ok=True)
    if len(host_bytes) > FILE_LIMIT:
        raise ValueError("host runtime exceeds 512 KiB")
    if len(guest_bytes) > FILE_LIMIT:
        guest_bytes, links = compact_catalog(guest_bytes)
        for at in range(0, len(links), FILE_LIMIT):
            (runtime_dir / link_name(at // FILE_LIMIT)).write_bytes(links[at : at + FILE_LIMIT])
    (runtime_dir / "host.pnrt.tns").write_bytes(host_bytes)
    (runtime_dir / "guest.pnrt.tns").write_bytes(guest_bytes)


def prepare(
    inputs: Path,
    out: Path,
    cached: Path | None = None,
    *,
    debug_allow_cas: bool = False,
) -> None:
    from boot_layers import SharedLayers, recover
    from cm_guest import derive as link_cm
    from guest_about import bind_edition
    from guest_link import derive as link_cx
    from guest_link import load_symbols
    from guest_parity import install_shared
    from resident_sparse import install_guard, install_sparse
    from return_link import link_return

    common = SharedLayers()

    cm = out / "cm"
    cm.mkdir(parents=True, exist_ok=True)
    source = inputs / "cm"
    for f in source.iterdir():
        if f.suffix in (".h", ".ld", ".json", ".S"):
            shutil.copyfile(f, cm / f.name)
    files = out / "files"
    for folder in ("os", "runtime"):
        (files / folder).mkdir(parents=True, exist_ok=True)
    bindings = []
    templates: dict[int, bytes] = {}
    for cx, key in enumerate((CM, CX)):
        source = inputs / ("noncas" if cx else "cas")
        if cached:
            main, undo, identity = (
                (cached / f"{cx}.{suffix}").read_bytes() for suffix in ("os", "inv", "id")
            )
        else:
            main, undo, identity = encode_os(inputs, bool(cx))
        start = 0x16FB000 if cx else 0x1718000
        welcome = (inputs / ("welcome-cx.bin" if cx else "welcome-cm.bin")).read_bytes()
        target = bytearray()
        expand(main, target)
        if not cx:
            # This is a private linker input, never the PNOS identity.
            # Install the CM packed font layout into the historical object.
            seed = bytearray((inputs / "cas.bin").read_bytes())
            for off, size, _ in json.loads((inputs / "fonts.json").read_text()):
                seed[off : off + size] = target[off : off + size]
            target = seed
        apply(target, (source / "guest.edits").read_bytes())
        for part in ("guest-prefix.bin", "resident.bin", "guest-suffix.bin"):
            target.extend((source / part).read_bytes())
        if len(target) != start or len(welcome) != (0x5000 if cx else 0x4000):
            raise ValueError("unexpected Welcome slot geometry")
        target.extend(welcome)
        pages = private_pages(target, bool(cx))
        install_regions(target, pages, bool(cx))
        install_shared(target, bool(cx), out)
        install_resident_fast(target, pages, out, cx=bool(cx))
        install_sparse(target, pages, out, bool(cx))
        if not cx:
            install_cm_poll(target, out)
        else:
            from cx_guest.diagnostics import install
            from cx_nand_wait import (
                build_nand_wait,
                install_nand_wait,
            )

            install_nand_wait(
                target,
                pages,
                build_nand_wait(ROOT / "src/cx64_boot/cx_nand_wait.S", out),
            )
            install(target, out, cm / "pn_boot_font.private.h")
        from stock_host_power import install_host_power

        install_host_power(target, bool(cx), out, inputs)
        install_guard(target, out)
        templates[1 if cx else 2] = bytes(target)
        name = "6.4.0.74" + ("" if cx else "-cas")
        symbols = load_symbols(inputs / "relocations", name, key, identity)
        link_return(target, out, name, symbols, bool(cx))
        bind_edition(target, bool(cx), key)
        version = "6.4.0.74"
        bind_ndless(target, bool(cx), version, key >> 24 == 0x1E)
        header, tail = runtime(main, bytes(target), bool(cx), shared=common)
        prefix, host, suffix = split(tail)
        section = install_manifest(
            (source / "resources.zip").read_bytes(), bool(cx), python_libraries=True
        )
        path = files / "os" / (name + ".pnos.tns")
        path.write_bytes(pnos(key, main, undo, identity, section, 3 if cx else 1))
        bindings.append(Binding(1 if cx else 2, version, path, header, prefix, host, suffix))
        print(
            name,
            "compressed staging",
            128 + len(main) + len(tail),
            "resident",
            len(host),
            "guest",
            len(prefix + suffix),
        )
    original = (inputs / "cx.bin").read_bytes()
    cas = (inputs / "cas-clean.bin").read_bytes()
    for file in sorted((inputs / "os").glob("*.pnos.tns")):
        shutil.copyfile(file, files / "os" / file.name)
    for path in sorted((files / "os").glob("*.pnos.tns")):
        data = path.read_bytes()
        _, key, n, inverse, *_, identity, _ = OS.unpack_from(data)
        stem = path.name.removesuffix(".pnos.tns")
        version = stem.removesuffix("-cas")
        body = data[128 : 128 + n]
        raw = recover(body, data[128 + n : 128 + n + inverse])
        if digest(raw) != identity:
            raise ValueError(f"guest image mismatch for {stem}")
        symbols = load_symbols(inputs / "relocations", stem, key, identity)
        for family, template in templates.items():
            # The native 6.4 variants were linked when assembling the two
            # memory layouts. Every other guest uses the exact same hosts.
            if (family, key) in ((1, CX), (2, CM)):
                continue
            if family == 2:
                image = link_cm(template, cas, raw, out, inputs, stem=stem, symbols=symbols)
            else:
                from rebuild_welcome import cx_welcome

                image = link_cx(
                    template,
                    original,
                    raw,
                    inputs / "relocations",
                    stem,
                    debug_allow_cas=debug_allow_cas,
                    work=out,
                    os_id=key,
                    welcome=cx_welcome(out, stem, symbols),
                    symbols=symbols,
                )
            extra = data[128 + n : 128 + n + inverse] if family == 1 else b""
            linked = bytearray(image)
            link_return(linked, out, stem, symbols, family == 1)
            bind_edition(linked, family == 1, key)
            bind_ndless(linked, family == 1, version, key >> 24 == 0x1E)
            header, tail = runtime(body, bytes(linked), family == 1, inverse=extra, shared=common)
            prefix, host, suffix = split(tail)
            bindings.append(Binding(family, version, path, header, prefix, host, suffix))
            print(
                f"{stem} family {family} staging {128 + len(body) + len(extra) + len(tail)}",
                flush=True,
            )
    publish(out, bindings, debug_allow_cas=debug_allow_cas)


def link(inputs: Path, out: Path, *, debug_allow_cas: bool = False) -> None:
    from cx_guest.launcher import build

    cm_sram(out / "cm")
    build(
        inputs / "gate",
        inputs / "bindings",
        inputs / "noncas/guest-prefix.bin",
        out / "launcher",
        out / "cm",
        model=True,
        debug_allow_cas=debug_allow_cas,
    )
    shutil.copyfile(out / "launcher/launcher.tns", out / "files/launcher.tns")


if __name__ == "__main__":
    os.umask(0o077)
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument(
        "--guests-for",
        type=Path,
        help="existing build directory, skip launcher and host publication",
    )
    cli.add_argument("inputs", type=Path)
    cli.add_argument("output", type=Path)
    cli.add_argument("--debug-allow-cas", action="store_true")
    args = cli.parse_args()
    prepare(
        args.inputs.resolve(),
        args.output.resolve(),
        debug_allow_cas=args.debug_allow_cas,
    )
    if args.guests_for:
        base = args.guests_for
        prior = base / "files/runtime/guest.pnrt.tns"
        with prior.open("rb") as stream:
            old_catalog = stream.read(LARGE_GUEST_BYTES)
            if catalog_mode(old_catalog) != int(args.debug_allow_cas):
                raise ValueError("standard and debug catalogs cannot be mixed")
        if (
            not old_catalog.startswith(COMPACT_TAG)
            and (args.output / "files/runtime/links.pnrt.tns").is_file()
        ):
            raise ValueError("the first compact catalog also requires a launcher update")
        host = Path("files/runtime/host.pnrt.tns")
        if (args.output / host).read_bytes() != (base / host).read_bytes():
            raise ValueError("host runtime changed, rebuild the installation")
        (args.output / host).unlink()
        for path in (args.output / "files/os").glob("*.pnos.tns"):
            old = base / "files/os" / path.name
            if old.exists() and path.read_bytes() == old.read_bytes():
                path.unlink()
    else:
        link(
            args.inputs.resolve(),
            args.output.resolve(),
            debug_allow_cas=args.debug_allow_cas,
        )
