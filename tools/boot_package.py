"""Build a single handheld folder. Generated assets and ROM inputs stay private."""

import argparse
import json
import os
import re
import shutil
import struct
import subprocess
from pathlib import Path
from zlib import crc32

from boot_disk39 import install_manifest
from boot_layers import BLOCK, CM, CX, apply, encode_os, expand, runtime
from resident_fast import install_cm_poll, install_resident_fast
from resident_pages import private_pages
from vbf_regions import install_regions

ROOT = Path(__file__).resolve().parents[1]
OS = struct.Struct("<8s8I32s52xI")
ENTRY = struct.Struct("<4I")
PROFILE = struct.Struct("<I32s28s")
RUNTIME_SLOTS = (64 - 8) // ENTRY.size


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
    profiles: dict[int, bytes] | list[bytes] | None = None,
) -> bytes:
    """Retain the PNRT layout. Multiple host bindings may use one PNOS ID.

    Both files use the same slot for repeated IDs. For a single binding per OS
    the legacy builder's profile dictionary produces exactly the same bytes.
    """
    if isinstance(profiles, dict):
        profiles = [profiles[key] for key, _, _ in rows]
    if profiles is not None and len(profiles) != len(rows):
        raise ValueError("expected one profile for each runtime slot")
    data = bytearray()
    index = bytearray(tag)
    bindings: set[tuple[int, int]] = set()
    for slot, (key, body, split_at) in enumerate(rows):
        if profiles is not None:
            profile = profiles[slot]
            binding = (key, PROFILE.unpack(profile)[0])
            if binding in bindings:
                raise ValueError("duplicate runtime for the same OS and host family")
            bindings.add(binding)
            data.extend(profile)
        index.extend(ENTRY.pack(key, 64 + len(data), len(body), split_at))
        data.extend(body)
    if len(rows) > RUNTIME_SLOTS or len(tag) != 8:
        raise ValueError("runtime index overflow")
    return bytes(index.ljust(64, b"\0") + data)


def resolve_runtime(
    host: bytes, guest: bytes, key: int, identity: bytes, family: int | None = None
) -> tuple[bytes, bytes, int]:
    """Resolve a PNRT pair for offline reconstruction under the handheld slot rules."""

    def slots(data: bytes, tag: bytes) -> dict[int, tuple[int, int, int]]:
        if len(data) < 64 or data[:8] != tag:
            raise ValueError("invalid runtime directory")
        rows = {}
        for i in range(RUNTIME_SLOTS):
            product, offset, length, split_at = ENTRY.unpack_from(data, 8 + i * ENTRY.size)
            if product == key:
                rows[i] = (offset, length, split_at)
        return rows

    h, g = slots(host, b"PNHOST01"), slots(guest, b"PNGUES01")
    if not key or len(h) != len(g):
        raise ValueError("unpaired runtime bindings")
    pairs = []
    for i, (pos, length, split_at) in g.items():
        if i not in h and len(h) != 1:
            continue
        start, size, _ = h[i] if len(h) > 1 else next(iter(h.values()))
        if not (64 <= start < 16 << 20 and 0 < size < 8 << 20 and start + size <= len(host)):
            continue
        if not (
            64 + PROFILE.size <= pos < 16 << 20
            and 128 < length < 8 << 20
            and pos + length <= len(guest)
            and split_at < length - 128
        ):
            continue
        model, build, label = PROFILE.unpack_from(guest, pos - PROFILE.size)
        if model not in (1, 2) or (family is not None and family != model):
            continue
        if build == identity and label[0] and not label[-1]:
            pairs.append((host[start : start + size], guest[pos : pos + length], split_at))
    if len(pairs) != 1:
        raise ValueError(f"no unique binding for OS {key:#x} and host family {family}")
    return pairs[0]


def cm_sram(cm: Path) -> None:
    commands = json.loads((cm / "sram.json").read_bytes())
    for args in commands:
        cmd = [s.replace("@CM@", str(cm)).replace("@SRC@", str(ROOT)) for s in args]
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
    host, guest, split = resolve_runtime(
        (runtime / "host.pnrt.tns").read_bytes(),
        (runtime / "guest.pnrt.tns").read_bytes(),
        key,
        identity,
        family,
    )
    if guest[:4] != b"PNCZ" or not 0 < split < len(guest) - 128:
        raise ValueError("invalid guest runtime")
    body = bytearray()
    for part in (
        os_file[OS.size : OS.size + length],
        guest[128 : 128 + split],
        host,
        guest[128 + split :],
    ):
        if expand(part, body) != len(part):
            raise ValueError("unexpected trailing data")
    return bytes(body)


def write_pins(cm: Path, rows: list[tuple[int, int, bytes, bytes]]) -> None:
    """Use the PNRT bindings, independent of directory order or file name."""

    def array(data: bytes) -> str:
        return "{" + ",".join(map(str, data)) + "}"

    catalog = []
    cm_headers = []
    seen = set()
    for key, family, identity, header in rows:
        if (
            (key, family) in seen
            or family not in (1, 2)
            or len(identity) != 32
            or len(header) != 128
        ):
            raise ValueError("ambiguous or malformed runtime binding")
        seen.add((key, family))
        catalog.append(f"{{{key}u,{family}u,{array(identity)},{array(header)}}}")
        if family == 2:
            cm_headers.append(array(header))
    if not cm_headers or len(rows) > RUNTIME_SLOTS:
        raise ValueError("invalid unified runtime catalog")
    (cm / "boot39_pin.h").write_text(
        "static const struct pn_release pn_releases[]={" + ",\n".join(catalog) + "};\n"
    )
    # SRAM has no filesystem or live pointer to the launcher's directory.
    # Retain only headers that this decoder can actually receive.
    template = (cm / "expected_image.h").read_text().split("#ifndef PN_OTHER_BASE")[0]
    template, count = re.subn(
        r"pn_expected_header\[128\]=\{[^}]+\}",
        "pn_expected_header[128]=" + cm_headers[0],
        template,
    )
    if count != 1:
        raise ValueError("missing SRAM header slot")
    if len(cm_headers) > 1:
        template += (
            "static const unsigned char pn_other_headers[][128]={"
            + ",".join(cm_headers[1:])
            + "};\n#define PN_OTHER_COUNT "
            + str(len(cm_headers) - 1)
            + "u\n"
        )
    (cm / "expected_image.h").write_text(template)


def prepare(inputs: Path, out: Path, cached: Path | None = None) -> None:
    from guest_parity import install_shared

    cm = out / "cm"
    cm.mkdir(parents=True, exist_ok=True)
    source = inputs / "cm"
    for f in source.iterdir():
        if f.suffix in (".h", ".ld", ".json", ".S"):
            shutil.copyfile(f, cm / f.name)
    files = out / "files"
    for folder in ("os", "runtime"):
        (files / folder).mkdir(parents=True, exist_ok=True)
    hosts = []
    guests = []
    profiles = []
    pins = []
    catalog: dict[int, list[str]] = {}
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
        header, tail = runtime(main, bytes(target), bool(cx))
        prefix, host, suffix = split(tail)
        hosts.append((key, host, 0))
        guests.append((key, header + prefix + suffix, len(prefix)))
        section = install_manifest(
            (source / "resources.zip").read_bytes(), bool(cx), python_libraries=True
        )
        version = "6.4.0.74"
        label = version + (" Non-CAS" if cx else " CAS")
        profiles.append(PROFILE.pack(1 if cx else 2, identity, label.encode("ascii")))
        catalog[key] = [version, identity.hex()]
        name = version + ("" if cx else "-cas")
        (files / "os" / (name + ".pnos.tns")).write_bytes(
            pnos(key, main, undo, identity, section, 3 if cx else 1)
        )
        pins.append((key, 1 if cx else 2, identity, header))
        print(
            name,
            "compressed staging",
            128 + len(main) + len(tail),
            "resident",
            len(host),
            "guest",
            len(prefix + suffix),
        )
    template = (ROOT / "tools/pnos/pnos.html").read_text(encoding="utf-8")
    (out / "phoeNirvana.html").write_text(
        template.replace("/* release catalog */{}", json.dumps(catalog)), encoding="utf-8"
    )
    write_pins(cm, pins)
    (files / "runtime/host.pnrt.tns").write_bytes(bundle(b"PNHOST01", hosts))
    (files / "runtime/guest.pnrt.tns").write_bytes(bundle(b"PNGUES01", guests, profiles))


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
    cli.add_argument("inputs", type=Path)
    cli.add_argument("output", type=Path)
    cli.add_argument("--debug-allow-cas", action="store_true")
    args = cli.parse_args()
    prepare(args.inputs.resolve(), args.output.resolve())
    link(
        args.inputs.resolve(),
        args.output.resolve(),
        debug_allow_cas=args.debug_allow_cas,
    )
