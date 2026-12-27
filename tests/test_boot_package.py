"""The public PC package builder and the actual handheld reader, with synthetic bytes."""

import io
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
from boot_package import PROFILE, bundle, pnos, resolve_runtime
from build_cx_gate import PACKED, TABLE, table
from resident_pages import BASE, private_pages, small_page
from vbf_regions import REGION_SLOTS, region_words

if TYPE_CHECKING:
    from tests.model.disk_pages import compile_manager
else:
    from model.disk_pages import compile_manager


class Package(unittest.TestCase):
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
                archive.writestr("embedresources.zip", b"data" * 300000)
            manifest = install_manifest(parts.getvalue(), False, False)
            body = b"fake" * 20000
            host, prefix, suffix = b"host", b"guest", b"patches"
            header = bytearray(b"PNCZ".ljust(128, b"\0"))
            struct.pack_into("<I", header, 36, crc32(body + prefix + host + suffix))
            profiles = {CM: PROFILE.pack(2, digest(body), b"6.4.0.74 CAS")}
            (rt / "host.pnrt.tns").write_bytes(bundle(b"PNHOST01", [(CM, host, 0)]))
            (rt / "guest.pnrt.tns").write_bytes(
                bundle(b"PNGUES01", [(CM, bytes(header) + prefix + suffix, len(prefix))], profiles)
            )
            src = folder / "arbitrary.pnos.tns"
            src.write_bytes(pnos(CM, body, b"ignored", digest(body), manifest, 0))
            self.assertEqual(int(subprocess.check_output([run, root, "ok", "1one;111"])), 0)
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
            self.assertFalse(offered(debug))
            # Synthetic CX binding for the same product. Only debug opts in.
            profiles[CM] = PROFILE.pack(1, digest(body), b"6.4.0.74 CAS")
            (rt / "guest.pnrt.tns").write_bytes(
                bundle(b"PNGUES01", [(CM, bytes(header) + prefix + suffix, len(prefix))], profiles)
            )
            self.assertFalse(offered(run))
            self.assertTrue(offered(debug))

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
                hosts.append((CM, host, 0))
                guests.append((CM, bytes(header) + prefix + suffix, len(prefix)))
            host_file = rt / "host.pnrt.tns"
            guest_file = rt / "guest.pnrt.tns"
            host_file.write_bytes(bundle(b"PNHOST01", hosts))
            guest_file.write_bytes(bundle(b"PNGUES01", guests, profiles))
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
            # Exercise the third directory slot and a uniquely keyed host in a different slot.
            third = CM + 1
            extended = bundle(
                b"PNGUES01", [*guests, (third, *guests[1][1:])], [*profiles, profiles[1]]
            )
            other = bundle(b"PNHOST01", [(third, b"third", 0), *hosts])
            self.assertEqual(resolve_runtime(other, extended, third, digest(body), 1)[0], b"third")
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
                bundle(b"PNGUES01", guests, profiles[:1])
            with self.assertRaises(ValueError):
                bundle(b"PNGUES01", guests, profiles[:1] * 2)
            host_file.write_bytes(bundle(b"PNHOST01", hosts[:1]))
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
