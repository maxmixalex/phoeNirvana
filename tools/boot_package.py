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

from boot_disk39 import stock_resources
from boot_layers import BLOCK, CM, CX, apply, digest, encode_os, expand, runtime
from guest_ndless import bind_cm_sdk, bind_ndless, profile_label
from pnos_resources import compact_packet
from resident_fast import install_cm_poll, install_resident_fast
from resident_pages import private_pages
from vbf_regions import install_regions

ROOT = Path(__file__).resolve().parents[1]
OS = struct.Struct("<8s8I32s52xI")
ENTRY = struct.Struct("<4I")
PROFILE = struct.Struct("<I32s28s")
HOST_TAG = b"PNHOST03"
GUEST_TAG = b"PNGUES09"
HOST_LIMIT = 512 * 1024
GUEST_LIMIT = 16 << 20
LINK = struct.Struct("<4I")
RECORD_SIZE = 4 + PROFILE.size
DESCRIPTOR_SIZE = 128 + 12 + LINK.size + 4
# Physical offsets of the common prefix and compressed suffix, and the
# compressed suffix length. Profiles and PNCZ headers retain their positions.
SPANS = struct.Struct("<III")
HOST_SLOTS = 12
RUNTIME_SLOTS = 96
INDEX_BYTES = 16 + HOST_SLOTS * ENTRY.size
GUEST_BYTES = 16 + RUNTIME_SLOTS * ENTRY.size


def compact_layout(data: bytes) -> tuple[int, int]:
    """End of sequential profiles and start of deduplicated payload."""
    count = sum(bool(row[0]) for row in ENTRY.iter_unpack(data[8 : GUEST_BYTES - 8]))
    offset = GUEST_BYTES + count * RECORD_SIZE
    end = offset + count * DESCRIPTOR_SIZE
    if not count or not end <= len(data) <= GUEST_LIMIT:
        raise ValueError("invalid compact guest layout")
    return offset, end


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
    if not 1 <= len(rows) <= (HOST_SLOTS if tag == HOST_TAG else RUNTIME_SLOTS):
        raise ValueError("runtime index overflow")
    if tag == HOST_TAG:
        if profiles is not None:
            raise ValueError("expected a host directory")
        index = bytearray(tag)
        data = bytearray()
        families = set()
        for family, body, split_at in rows:
            if family not in (1, 2) or family in families or split_at or not body:
                raise ValueError("invalid or duplicate host binding")
            families.add(family)
            index.extend(ENTRY.pack(family, INDEX_BYTES + len(data), len(body), 0))
            data.extend(body)
        if len(data) + INDEX_BYTES > HOST_LIMIT:
            raise ValueError("host runtime exceeds 512 KiB")
        # Bit 0 advertises sparse PNVD support.
        index = index.ljust(INDEX_BYTES - 8, b"\0") + struct.pack("<I", 1)
        return bytes(index + struct.pack("<I", crc32(index)) + data)
    if tag != GUEST_TAG or profiles is None or len(profiles) != len(rows):
        raise ValueError("expected one profile for each guest slot")
    return release_catalog(rows, profiles, int(debug_allow_cas))


def release_catalog(
    guests: list[tuple[int, bytes, int]], profiles: list[bytes], mode: int
) -> bytes:
    """The menu reads the roster sequentially. Only a selected binding
    needs its descriptor, dictionary and LZ4 edits."""
    from lz4.block import compress

    records = []
    samples: dict[int, set[bytes]] = {}
    seen = set()
    for (key, body, cut), profile in zip(guests, profiles, strict=True):
        family, _, label = PROFILE.unpack(profile)
        if not key or family not in (1, 2) or (key, family) in seen:
            raise ValueError("invalid or duplicate runtime binding")
        seen.add((key, family))
        if not label[0] or label[-1] or not 0 < cut < len(body) - 128 or len(body) >= 8 << 20:
            raise ValueError("invalid guest runtime")
        tail = body[128 + cut :]
        packed = BLOCK.unpack_from(tail)[1] if len(tail) >= BLOCK.size else 0
        if packed > len(tail) - BLOCK.size:
            packed = 0
        start = BLOCK.size if packed else 0
        edits = tail[:start] + tail[start + packed :]
        if not 0 < len(edits) <= 65535:
            raise ValueError("guest edit block outside handheld bounds")
        samples.setdefault(family, set()).add(edits)
        records.append((key, family, body, cut, profile, tail[start : start + packed], edits))

    directory = bytearray(GUEST_TAG)
    rows = bytearray()
    descriptors = bytearray()
    pool = bytearray()
    base = GUEST_BYTES + len(records) * (RECORD_SIZE + DESCRIPTOR_SIZE)
    offsets: dict[bytes, int] = {}

    def intern(data: bytes) -> int:
        if data not in offsets:
            offsets[data] = base + len(pool)
            pool.extend(data)
        return offsets[data]

    def encode(data: bytes, dictionary: bytes) -> bytes:
        if data == dictionary:
            return b""
        return bytes(
            compress(
                data, mode="high_compression", compression=11, store_size=False, dict=dictionary
            )
        )

    # Minimize the complete installed catalog. Each layout needs one
    # dictionary, itself a real binding, and no dictionary lookup table.
    def representative(sample: set[bytes]) -> bytes:
        return min(
            sorted(sample),
            key=lambda block: len(block) + sum(len(encode(other, block)) for other in sample),
        )

    anchors = {k: representative(v) for k, v in samples.items()}
    for key, family, body, cut, profile, shared, edits in sorted(records):
        prefix = intern(body[128 : 128 + cut])
        suffix = intern(shared)
        anchor = anchors[family]
        delta = encode(edits, anchor)
        if len(delta) > 65535:
            raise ValueError("compressed edit block outside handheld bounds")
        link = LINK.pack(intern(anchor), len(anchor), intern(delta), len(delta))
        directory.extend(ENTRY.pack(key, GUEST_BYTES + len(rows) + RECORD_SIZE, len(body), cut))
        checksum = crc32(struct.pack("<I", key) + profile)
        rows.extend(struct.pack("<I", checksum) + profile)
        desc = body[:128] + SPANS.pack(prefix, suffix, len(shared)) + link
        descriptors.extend(desc + struct.pack("<I", crc32(desc, checksum)))
    directory = directory.ljust(GUEST_BYTES - 8, b"\0") + struct.pack("<I", mode)
    directory.extend(struct.pack("<I", crc32(directory)))
    if base + len(pool) > GUEST_LIMIT:
        raise ValueError("guest runtime outside launcher bounds")
    return bytes(directory + rows + descriptors + pool)


def decode_edits(guest: bytes, start: int, local: int, own: int) -> bytes:
    from lz4.block import decompress

    a, n, b, m = LINK.unpack_from(guest, local)
    if (
        not 0 < own <= 65535
        or not 0 < n <= 65535
        or a < start
        or a + n > len(guest)
        or b < start
        or m > 65535
        or b + m > len(guest)
    ):
        raise ValueError("invalid adapter data")
    anchor = guest[a : a + n]
    if m:
        try:
            data = bytes(decompress(guest[b : b + m], uncompressed_size=own, dict=anchor))
        except RuntimeError as exc:
            raise ValueError("damaged edit block") from exc
    else:
        data = anchor
    if len(data) != own:
        raise ValueError("wrong edit length")
    return data


def guest_directory(data: bytes) -> tuple[int, int]:
    """Return the checked directory length and build mode, excluding any payload."""
    size = GUEST_BYTES
    if data[:8] != GUEST_TAG or len(data) < size:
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
) -> tuple[bytes, bytes, int]:
    """Select the same resident and guest as the handheld, in any directory order."""

    directory_bytes, _ = guest_directory(guest)
    descriptors, pool = compact_layout(guest)
    if (
        len(host) < INDEX_BYTES
        or host[:8] != HOST_TAG
        or crc32(host[: INDEX_BYTES - 4]) != struct.unpack_from("<I", host, INDEX_BYTES - 4)[0]
    ):
        raise ValueError("invalid runtime directory")
    residents = list(ENTRY.iter_unpack(host[8 : INDEX_BYTES - 8]))
    pairs = []
    index = ENTRY.iter_unpack(guest[8 : directory_bytes - 8])
    for slot, (product, pos, length, split_at) in enumerate(index):
        if product and (pos != directory_bytes + (slot + 1) * RECORD_SIZE or pos > descriptors):
            raise ValueError("invalid profile position")
        if not (
            product == key
            and key
            and directory_bytes + 4 + PROFILE.size <= pos < 16 << 20
            and 128 < length < 8 << 20
            and 0 < split_at < length - 128
        ):
            continue
        model, build, label = PROFILE.unpack_from(guest, pos - PROFILE.size)
        if model not in (1, 2) or (family is not None and family != model):
            continue
        if build != identity or not label[0] or label[-1]:
            continue
        (expected,) = struct.unpack_from("<I", guest, pos - PROFILE.size - 4)
        checksum = crc32(struct.pack("<I", key) + guest[pos - PROFILE.size : pos])
        if expected != checksum:
            raise ValueError("damaged guest profile")
        pos = descriptors + slot * DESCRIPTOR_SIZE
        (expected,) = struct.unpack_from("<I", guest, pos + DESCRIPTOR_SIZE - 4)
        size = DESCRIPTOR_SIZE - 4
        if crc32(guest[pos : pos + size], checksum) != expected:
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
                or min(a, b) < pool
                or a + split_at > len(guest)
                or b + packed > len(guest)
            ):
                raise ValueError("invalid shared guest span")
            edits = decode_edits(guest, pool, local, own)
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
        if cmd[-1].endswith("/compressed_sram.c.o"):
            cmd[1:1] = ["-DPN_WARM", f"-I{ROOT}/src/launcher_v2"]
        if cmd[-1].endswith("/pn_nest_handoff.c.o"):
            cmd = ["-mthumb" if arg == "-marm" else arg for arg in cmd]
        if cmd[-1].endswith(".o"):
            Path(cmd[-1]).parent.mkdir(exist_ok=True, parents=True)
        subprocess.run(cmd, check=True, cwd=cm)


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
        if (
            tag != b"PNOS0001"
            or crc32(meta[:-4]) != checksum
            or key >> 24 not in (0x1D, 0x1E, 0x1F)
        ):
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
        label = profile_label(version, key >> 24 == 0x1E, exact=key >> 24 == 0x1F)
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
    from warm_link import link_switch as link_return
    from warm_reader import install as install_reader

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
        install_reader(target, pages, out, bool(cx))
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
        bind_ndless(target, bool(cx), version, key >> 24 == 0x1E, exact=key >> 24 == 0x1F)
        if not cx:
            bind_cm_sdk(target)
        header, tail = runtime(main, bytes(target), bool(cx), shared=common)
        prefix, host, suffix = split(tail)
        resources = stock_resources(
            (source / "resources.zip").read_bytes(), "tco2" if cx else "tcc2"
        )
        path = files / "os" / (name + ".pnos.tns")
        path.write_bytes(pnos(key, main, undo, identity, resources.manifest, resources.mask))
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
        edition_suffix = {0x1D: "", 0x1E: "-cas", 0x1F: "-exact"}[key >> 24]
        version = stem.removesuffix(edition_suffix)
        if (
            not stem.endswith(edition_suffix)
            or version.count(".") != 3
            or not all(v.isdigit() for v in version.split("."))
        ):
            raise ValueError(f"wrong edition or release name for {stem}")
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
            bind_ndless(linked, family == 1, version, key >> 24 == 0x1E, exact=key >> 24 == 0x1F)
            if family == 2:
                bind_cm_sdk(linked)
            header, tail = runtime(body, bytes(linked), family == 1, inverse=extra, shared=common)
            prefix, host, suffix = split(tail)
            bindings.append(Binding(family, version, path, header, prefix, host, suffix))
            print(
                f"{stem} family {family} staging {128 + len(body) + len(extra) + len(tail)}",
                flush=True,
            )
    publish(out, bindings, debug_allow_cas=debug_allow_cas)
    for path in sorted((files / "os").glob("*.pnos.tns")):
        path.write_bytes(compact_packet(path.read_bytes()))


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
            old_catalog = stream.read(GUEST_BYTES)
            if catalog_mode(old_catalog) != int(args.debug_allow_cas):
                raise ValueError("standard and debug catalogs cannot be mixed")
        current = args.output / "files/runtime/guest.pnrt.tns"
        if prior.read_bytes() == current.read_bytes():
            current.unlink()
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
