"""The public PC package builder and the actual handheld reader, with synthetic bytes."""

import io
import json
import os as system
import struct
import subprocess
import tempfile
import unittest
import zipfile
from pathlib import Path
from typing import TYPE_CHECKING, Any
from zlib import crc32

from boot_disk39 import install_manifest
from boot_layers import CM, apply, compress, digest, edits, record, recover, stream
from boot_package import (
    DESCRIPTOR_SIZE,
    ENTRY,
    GUEST_TAG,
    HOST_TAG,
    INDEX_BYTES,
    PROFILE,
    RUNTIME_SLOTS,
    Binding,
    bundle,
    compact_layout,
    guest_directory,
    pnos,
    publish,
    resolve_runtime,
    unpack,
)
from build_cx_gate import PACKED, TABLE, table
from pnos_resources import compact_packet
from resident_pages import BASE, private_pages, small_page
from vbf_regions import REGION_SLOTS, region_words

if TYPE_CHECKING:
    from tests.model.disk_pages import compile_manager
else:
    from model.disk_pages import compile_manager


class Package(unittest.TestCase):
    def test_guest_extension_without_relink(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            exe = compile_manager(work, real=True)
            docs = work / "documents"
            rt = docs / "runtime"
            folder = docs / "os"
            rt.mkdir(parents=True)
            folder.mkdir()
            host = b"resident"
            hosts = rt / "host.pnrt.tns"
            hosts.write_bytes(bundle(HOST_TAG, [(2, host, 0)]))
            original = (exe.read_bytes(), hosts.read_bytes())
            guests = rt / "guest.pnrt.tns"
            parts = io.BytesIO()
            with zipfile.ZipFile(parts, "w") as archive:
                archive.writestr("embedresources.zip", b"test" * 300000)
            manifest = install_manifest(parts.getvalue(), False, False)
            rows = []
            profiles = []
            for i in range(2):
                body = bytes([7 + i]) * 90000
                key = CM + i
                version = f"6.4.0.{74 + i}"
                profile = PROFILE.pack(2, digest(body), (version + " CAS").encode())
                header = bytearray(b"PNCZ".ljust(128, b"\0"))
                struct.pack_into("<I", header, 36, crc32(body + b"pre" + host + b"end"))
                profiles.append(profile)
                rows.append((key, bytes(header) + b"preend", 3))
                guests.write_bytes(bundle(GUEST_TAG, rows, profiles))
                (folder / f"{i}.pnos.tns").write_bytes(
                    pnos(key, body, b"", digest(body), manifest, 0)
                )
                self.assertEqual(
                    int(
                        subprocess.check_output([exe, work, "ok", f"{i + 1}disk{i};[{version}]11"])
                    ),
                    0,
                )
            self.assertEqual(original, (exe.read_bytes(), hosts.read_bytes()))
            # The second binding now exists. A damaged header, span or checksum must
            # not commit an update to the older record.
            disk = docs / "boot/disk0/disk.pnvd.tns"
            before = disk.read_bytes()
            payload = guests.read_bytes()
            at = compact_layout(payload)[0] + DESCRIPTOR_SIZE
            for offset in (at + 60, at + 128, at + DESCRIPTOR_SIZE - 4):
                bad = bytearray(payload)
                bad[offset] ^= 1
                guests.write_bytes(bad)
                result = subprocess.run(
                    [exe, work, "ok", "m511"],
                    env={**system.environ, "PN_TRACE": "1"},
                    check=True,
                    text=True,
                    capture_output=True,
                )
                self.assertIn("Cannot load target OS", result.stderr)
                self.assertEqual(before, disk.read_bytes())
            self.assertEqual(bundle(GUEST_TAG, rows, profiles), payload)

    def test_small_and_extended_catalogs_on_one_launcher(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            exe = compile_manager(work, real=True)
            rt = work / "documents/runtime"
            folder = work / "documents/os"
            rt.mkdir(parents=True)
            folder.mkdir()
            (rt / "host.pnrt.tns").write_bytes(bundle(HOST_TAG, [(2, b"host", 0)]))
            guests = rt / "guest.pnrt.tns"

            def menu(keys: str) -> str:
                return subprocess.run(
                    [exe, work, "ok", keys],
                    env={**system.environ, "PN_TRACE": "1"},
                    text=True,
                    capture_output=True,
                    check=True,
                ).stderr

            rows, profiles = [], []
            body = b"guest" * 4
            for i in range(RUNTIME_SLOTS):
                version = f"6.4.0.{100 + i}"
                key = CM + i
                (folder / f"{i}.pnos.tns").write_bytes(
                    pnos(key, body, b"", digest(body), b"manifest", 0)
                )
                rows.append((key, bytes(128) + b"leadend", 4))
                profiles.append(PROFILE.pack(2, digest(body), (version + " CAS").encode()))
                if i + 1 not in (32, 33, 72, RUNTIME_SLOTS):
                    continue
                data = bundle(GUEST_TAG, rows, profiles)
                size = 1552
                self.assertEqual(data[:8], b"PNGUES09")
                self.assertEqual(guest_directory(data), (size, 0))
                self.assertEqual(ENTRY.unpack_from(data, 8)[1], size + 4 + PROFILE.size)
                guests.write_bytes(data)
                self.assertEqual(menu("g20x").count("\nOS "), i + 1)
                self.assertIn("Virtual Disk Size", menu(f"1test;[{version}]x"))
            # Damage a slot on each page. No partially checked rows may escape.
            for at in (12, 524, 1036):
                damaged = bytearray(guests.read_bytes())
                damaged[at] ^= 1
                guests.write_bytes(damaged)
                with self.assertRaises(ValueError):
                    guest_directory(bytes(damaged))
                self.assertNotIn("\nOS ", menu("g20x"))
                guests.write_bytes(data)

    def test_storage_builders_agree(self) -> None:
        for writable, flags in [(False, 10), (True, 0x55E)]:
            self.assertEqual(small_page(PACKED, writable, private=True), PACKED | flags)
        self.assertEqual(small_page(0x11538000, True), 0x11538552)
        self.assertEqual(REGION_SLOTS, 24)
        self.assertIn((0x2E4, 0x65DC, 0x3240C), region_words(0))
        rows: list[dict[str, Any]] = [
            {"va": 0x10440000 + i * 4096, "offset": i * 4096, "permissions": perm}
            for i, perm in enumerate(("rx", "rw"))
        ]
        fresh = table(rows)
        image = bytearray(TABLE - BASE) + fresh
        # A packaged legacy input lacks C and B. Only its private cells change.
        for i, writable in enumerate((False, True)):
            page = PACKED + i * 4096
            site = image.index(
                struct.pack("<I", small_page(page, writable, private=True)), TABLE - BASE
            )
            struct.pack_into("<I", image, site, small_page(page, writable))
        self.assertEqual(
            private_pages(image, True), {row["va"]: PACKED - BASE + row["offset"] for row in rows}
        )
        self.assertEqual(image[TABLE - BASE :], fresh)
        struct.pack_into("<I", image, site, small_page(PACKED, True))
        with self.assertRaises(ValueError):
            private_pages(image, True)

    def test_font_roundtrip_and_patches(self) -> None:
        os = b"arm0" * 100
        original = os[:4] + b"text" + os[8:]
        inverse = compress(record(4, b"text"))
        body = stream(os, record(4, b"font"))
        self.assertEqual(recover(body, inverse), original)
        patched = bytearray(original)
        apply(patched, edits(original, os))
        self.assertEqual(bytes(patched), os)
        with self.assertRaises(ValueError):
            apply(patched, record(len(os) - 1, b"12"))

    def test_match_by_build_and_read_split_runtime(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            run = compile_manager(root, real=True)
            folder = root / "documents/os"
            rt = root / "documents/runtime"
            folder.mkdir(parents=True)
            rt.mkdir()
            parts = io.BytesIO()
            with zipfile.ZipFile(parts, "w") as archive:
                archive.writestr("embedresources.zip", bytes(range(256)) * 4688)
            manifest = install_manifest(parts.getvalue(), False, False)
            body = b"fake" * 20000
            host, prefix, suffix = b"host", b"guest", b"patches"
            header = bytearray(b"PNCZ".ljust(128, b"\0"))
            struct.pack_into("<I", header, 36, crc32(body + prefix + host + suffix))
            profiles = [PROFILE.pack(2, digest(body), b"6.4.0.74 CAS")]
            (rt / "host.pnrt.tns").write_bytes(bundle(HOST_TAG, [(1, host, 0), (2, host, 0)]))
            (rt / "guest.pnrt.tns").write_bytes(
                bundle(GUEST_TAG, [(CM, bytes(header) + prefix + suffix, len(prefix))], profiles)
            )
            src = folder / "arbitrary.pnos.tns"
            legacy = pnos(CM, body, b"ignored", digest(body), manifest, 0)
            packed = compact_packet(legacy)
            self.assertLess(len(packed), len(legacy))
            src.write_bytes(packed)
            self.assertEqual(int(subprocess.check_output([run, root, "ok", "1one;111"])), 0)
            # A partial update must identify the broken pair and leave an
            # existing disk and the last selection alone. Restoring the pair
            # should make the same record bootable without re-registering it.
            disk = root / "documents/boot/one/disk.pnvd.tns"
            state = root / "documents/boot/state.pnbr.tns"
            initial = disk.read_bytes(), state.read_bytes()
            guest_file = rt / "guest.pnrt.tns"
            active = guest_file.read_bytes()

            def trace_issue(keys: str = "g200x") -> str:
                result = subprocess.run(
                    [run, root, "ok", keys],
                    check=True,
                    capture_output=True,
                    text=True,
                    env={**system.environ, "PN_TRACE": "1", "PN_WRITE_COUNT": "1"},
                )
                self.assertEqual(int(result.stdout), -1)
                self.assertIn("written=0", result.stderr)
                return result.stderr

            damaged = bytearray(active)
            damaged[12] ^= 1
            guest_file.write_bytes(damaged)
            self.assertIn("Check runtime/guest.pnrt.tns", trace_issue())
            for tag in (b"PNGUES04", b"PNGUES05", b"PNGUES06", b"PNGUES07", b"PNGUES08"):
                guest_file.write_bytes(tag + active[8:])
                trace = trace_issue()
                self.assertIn("Boot Manager | Launcher and runtime do not match.", trace)
                self.assertIn("one [Unavailable]", trace)
            self.assertIn("standard or debug edition.", trace_issue("1x"))
            guest_file.write_bytes(active[:32])
            self.assertIn("Check runtime/guest.pnrt.tns", trace_issue())
            guest_file.unlink()
            self.assertIn("Check runtime/guest.pnrt.tns", trace_issue())
            guest_file.write_bytes(active)
            host_file = rt / "host.pnrt.tns"
            current = host_file.read_bytes()
            host_file.write_bytes(b"PNHOST02" + current[8:])
            self.assertIn("Check runtime/host.pnrt.tns", trace_issue())
            host_file.write_bytes(current)
            missing = host_file.rename(rt / "missing")
            self.assertIn("Check runtime/host.pnrt.tns", trace_issue())
            missing.rename(host_file)
            self.assertEqual((disk.read_bytes(), state.read_bytes()), initial)
            # Switching between packed and raw resources requires no reinstall.
            src.write_bytes(legacy)
            self.assertEqual(int(subprocess.check_output([run, root, "ok", "!"])), 0)
            self.assertEqual(int(subprocess.check_output([run, root, "cx", "!"])), -1)
            src.write_bytes(pnos(CM, body, b"", digest(b"other"), manifest, 0))
            self.assertEqual(int(subprocess.check_output([run, root, "ok", "!"])), -1)

            debug_root = root / "debug"
            debug_root.mkdir()
            debug = compile_manager(debug_root, real=True, debug_allow_cas=True)
            src.write_bytes(pnos(CM, body, b"", digest(body), manifest, 0))

            def offered(executable: Path) -> bool:
                result = subprocess.run(
                    [executable, root, "cx", "1probe;1"],
                    capture_output=True,
                    check=True,
                    text=True,
                    env={**system.environ, "PN_TRACE": "1"},
                )
                return "Place a supported PNOS" not in result.stderr

            # A CM guest runtime is incompatible even in a debug build.
            guest_file.write_bytes(
                bundle(
                    GUEST_TAG,
                    [(CM, bytes(header) + prefix + suffix, len(prefix))],
                    profiles,
                    debug_allow_cas=True,
                )
            )
            self.assertIn("standard or debug edition.", trace_issue("1x"))
            self.assertFalse(offered(debug))
            # Synthetic CX binding for the same product. Only debug opts in.
            profiles[0] = PROFILE.pack(1, digest(body), b"6.4.0.74 CAS")
            (rt / "guest.pnrt.tns").write_bytes(
                bundle(GUEST_TAG, [(CM, bytes(header) + prefix + suffix, len(prefix))], profiles)
            )
            self.assertFalse(offered(run))
            guest_file.write_bytes(
                bundle(
                    GUEST_TAG,
                    [(CM, bytes(header) + prefix + suffix, len(prefix))],
                    profiles,
                    debug_allow_cas=True,
                )
            )
            self.assertTrue(offered(debug))

    def test_shared_code_keeps_each_guests_literal_edits(self) -> None:
        from boot_package import SPANS

        header = b"PNCZ".ljust(128, b"\0")
        prefix = stream(bytes(range(256)), b"")
        data = bytes(range(256)) * 3
        hosts = bundle(HOST_TAG, [(1, b"resident", 0)])
        rows = []
        profiles = []
        for i in (0, 1):
            suffix = stream(data, record(0, b"x" * (1 + i)))
            rows.append((CM + i, header + prefix + suffix, len(prefix)))
            profiles.append(PROFILE.pack(1, digest(data), b"test"))
        guest = bundle(GUEST_TAG, rows, profiles)
        spans = []
        for i, (key, body, cut) in enumerate(rows):
            pos = compact_layout(guest)[0] + i * DESCRIPTOR_SIZE
            spans.append(SPANS.unpack_from(guest, pos + 128))
            self.assertEqual(
                resolve_runtime(hosts, guest, key, digest(data), 1), (b"resident", body, cut)
            )
        self.assertEqual(spans[0], spans[1])
        self.assertGreater(spans[0][2], 0)
        damaged = bytearray(guest)
        struct.pack_into("<I", damaged, pos + 128 + 8, 0xFFFFFFFF)
        with self.assertRaises(ValueError):
            resolve_runtime(hosts, bytes(damaged), key, digest(data), 1)

    def test_same_guest_on_two_host_families(self) -> None:
        """Synthetic bindings exercise the selector, not a physical CX CAS release."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            exe = compile_manager(root, real=True)
            folder = root / "documents/os"
            rt = root / "documents/runtime"
            folder.mkdir(parents=True)
            rt.mkdir()
            parts = io.BytesIO()
            with zipfile.ZipFile(parts, "w") as archive:
                archive.writestr("embedresources.zip", b"abc" * 1000)
            manifest = install_manifest(parts.getvalue(), False, False)
            body = b"firmware" * 50
            src = folder / "shared.pnos.tns"
            src.write_bytes(pnos(CM, body, b"", digest(body), manifest, 0))
            hosts: list[tuple[int, bytes, int]] = []
            guests: list[tuple[int, bytes, int]] = []
            profiles: list[bytes] = []
            for family, name in [(2, b"cm"), (1, b"cx")]:
                host = name + b" resident"
                prefix, suffix = name + b" prefix", name + b" suffix"
                header = bytearray(b"PNCZ".ljust(128, b"\0"))
                struct.pack_into("<I", header, 36, crc32(body + prefix + host + suffix))
                profiles.append(PROFILE.pack(family, digest(body), b"6.4.0.74 CAS"))
                hosts.append((family, host, 0))
                guests.append((CM, bytes(header) + prefix + suffix, len(prefix)))
            host_file = rt / "host.pnrt.tns"
            guest_file = rt / "guest.pnrt.tns"
            host_file.write_bytes(bundle(HOST_TAG, hosts[::-1]))
            guest_file.write_bytes(bundle(GUEST_TAG, guests, profiles))
            # The desktop tool must pair the same residents as the ARM reader.
            with self.assertRaises(ValueError):
                resolve_runtime(host_file.read_bytes(), guest_file.read_bytes(), CM, digest(body))
            for index, family in enumerate((2, 1)):
                self.assertEqual(
                    resolve_runtime(
                        host_file.read_bytes(), guest_file.read_bytes(), CM, digest(body), family
                    ),
                    (hosts[index][1], guests[index][1], guests[index][2]),
                )
            # A new OS on the same host only consumes a guest slot.
            third = CM + 1
            extended = bundle(
                GUEST_TAG, [*guests, (third, *guests[1][1:])], [*profiles, profiles[1]]
            )
            self.assertEqual(
                resolve_runtime(host_file.read_bytes(), extended, third, digest(body), 1)[0],
                hosts[1][1],
            )
            with self.assertRaises(ValueError):
                bundle(HOST_TAG, hosts + hosts)
            # Put the selected bindings at the very end of the physical index.
            extras = [(CM - n - 1, *guests[1][1:]) for n in range(RUNTIME_SLOTS - 2)]
            guest_file.write_bytes(
                bundle(GUEST_TAG, extras + guests, [profiles[1]] * len(extras) + profiles)
            )
            # Distinct stream CRCs force the C reader to choose the right resident.
            for target in ("ok", "cx-cas"):
                with self.subTest(target=target):
                    self.assertEqual(
                        int(subprocess.check_output([exe, root, target, "1mine;111"])), 0
                    )
                    (root / "documents/boot/mine").rename(root / target)
            for target in ("cx", "cm"):
                scan = subprocess.run(
                    [exe, root, target, "g20x"],
                    text=True,
                    capture_output=True,
                    check=True,
                    env={**system.environ, "PN_TRACE": "1"},
                )
                self.assertNotIn("OS 6.4.0.74", scan.stderr)
            with self.assertRaises(ValueError):
                bundle(GUEST_TAG, guests, profiles[:1])
            with self.assertRaises(ValueError):
                bundle(GUEST_TAG, guests, profiles[:1] * 2)
            host_file.write_bytes(bundle(HOST_TAG, hosts[:1]))
            with self.assertRaises(ValueError):
                resolve_runtime(
                    host_file.read_bytes(), guest_file.read_bytes(), CM, digest(body), 1
                )
            # A missing host binding must not accidentally select the first one.
            scan = subprocess.run(
                [exe, root, "cx-cas", "g20x"],
                text=True,
                capture_output=True,
                check=True,
                env={**system.environ, "PN_TRACE": "1"},
            )
            self.assertNotIn("OS 6.4.0.74", scan.stderr)

    def test_publish_full_directory_with_two_residents(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            folder = root / "files/os"
            folder.mkdir(parents=True)
            (root / "cm").mkdir()
            (root / "cm/expected_image.h").write_text(
                "static const unsigned char pn_expected_header[128]={0};"
            )
            hosts = {1: b"CX resident", 2: b"CM resident"}
            releases = []
            expected = {}
            for index in range(RUNTIME_SLOTS // 2):
                raw = f"firmware {index}".encode()
                version = f"6.4.0.{74 + index}"
                path = folder / f"{index}.pnos.tns"
                path.write_bytes(
                    pnos(CM + index, stream(raw, b""), b"", digest(raw), b"resources", 1)
                )
                for family, host in hosts.items():
                    header = bytearray(b"PNCZ".ljust(128, b"\0"))
                    struct.pack_into("<I", header, 108, family)
                    prefix, suffix = bytes([index]), b"end"
                    releases.append(
                        Binding(
                            family,
                            version,
                            path,
                            bytes(header),
                            stream(prefix, b""),
                            stream(host, b""),
                            stream(suffix, b""),
                        )
                    )
                    expected[path.name, family] = raw + prefix + host + suffix
            publish(root, releases)
            host_data = (root / "files/runtime/host.pnrt.tns").read_bytes()
            self.assertEqual(
                len(host_data), INDEX_BYTES + sum(len(stream(host, b"")) for host in hosts.values())
            )
            self.assertEqual(
                [ENTRY.unpack_from(host_data, 8 + i * ENTRY.size)[0] for i in range(3)], [1, 2, 0]
            )
            for (name, family), image in expected.items():
                self.assertEqual(unpack(root / "files", Path(name), family=family), image)
            # The guest list must never be linked into the CM decoder.
            publish(root, releases[::-1])
            self.assertEqual(
                (root / "cm/expected_image.h").read_text(),
                "static const unsigned char pn_expected_header[128]={0};",
            )
            with self.assertRaisesRegex(ValueError, "host stream varies"):
                publish(root, [*releases[:-1], releases[-1]._replace(host=b"other")])
            with self.assertRaisesRegex(ValueError, "index overflow"):
                publish(root, [*releases, releases[0]])


class GuestExports(unittest.TestCase):
    def test_symbols_are_bound_to_guest_content_and_edition(self) -> None:
        from guest_link import load_symbols

        with tempfile.TemporaryDirectory() as here:
            root = Path(here)
            image = digest(b"guest")
            table = {"key": 7, "digest": image.hex(), "symbols": {"123": 0x10010000}}
            (root / "os.json").write_text(json.dumps(table))
            exports = load_symbols(root, "os", 7, image)
            self.assertEqual(exports[123], 0x10010000)
            with self.assertRaisesRegex(ValueError, "wrong symbol table"):
                load_symbols(root, "os", 8, image)
            with self.assertRaisesRegex(ValueError, "wrong symbol table"):
                load_symbols(root, "os", 7, digest(b"another image"))
            table["symbols"] = {"123": 0}
            (root / "os.json").write_text(json.dumps(table))
            with self.assertRaisesRegex(ValueError, "invalid guest export"):
                load_symbols(root, "os", 7, image)
