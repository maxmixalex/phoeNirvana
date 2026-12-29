"""Build CX II guest inputs entirely from synthetic files."""

import io
import struct
import tempfile
import unittest
import zipfile
from pathlib import Path

from cx_guest.factory import blank, container
from cx_guest.package import RESOURCES, Package, Update
from grow_disk import CX_PREFIX, B, grow, word
from prepare_cx2 import BLOCKS, RAW_BLOCK, capture, check_entry, create, model_block
from si34_launcher_handoff.disk_family import pack


def nested(files: dict[str, bytes]) -> bytes:
    blob = io.BytesIO()
    with zipfile.ZipFile(blob, "w") as archive:
        for name, data in files.items():
            archive.writestr(name, data)
    return blob.getvalue()


class Guest(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.path = self.root / "download.tco2"
        self.samples = nested(
            {"copysamples": b"en/a.tns\n/documents/a.tns\n", "locales/en/a.tns": b"content"}
        )
        self.files = {
            "manifest.txt": b"# TI-Nspire.tco2\r\n6.40.74\r\n",
            "TI-Nspire.hdr": (
                b"\x00\x11\x01\x80\x12"
                b"1D"
                b"\x80\xe1\x00"
                b"\x80\x2e\x00\x07"
                b"6.40.74"
                b"\x80\x88\x10\x00\x00\x00\x00\x00\x00\x18\x00"
            ),
            "TI-Nspire.dat": b"1024 \r\n",
            "TI-Nspire.img": b"stub",
            "samples.zip": self.samples,
            "resources.zip": nested({"x": b"live"}),
            "embedresources.zip": nested({"font": b"test"}),
        }
        self.path.write_bytes(nested(self.files))

    def test_resources(self) -> None:
        pkg = Package(self.path)
        data = pkg.resources()
        self.assertEqual(data["phoe-embed.zip"], self.files["embedresources.zip"])
        with zipfile.ZipFile(io.BytesIO(data["phoe-os.tco2"])) as z:
            self.assertEqual(tuple(z.namelist()), RESOURCES)
            for name in RESOURCES:
                self.assertEqual(z.read(name), self.files[name])
        with self.assertRaises(FileExistsError):
            create(self.root / "missing", pkg, self.path)

    def test_original_cx2_updates(self) -> None:
        # Older releases and CAS can boot in the stock simulator independently
        # of the old handheld disk factory and the compressed PNOS bindings.
        for suffix, product, model in (
            ("tcc2", "1C", "cx2-cas"),
            ("tco2", "1D", "cx2"),
            ("tct2", "1E", "cx2-t"),
        ):
            for version in ("6.20.333", "6.30.119", "6.40.74"):
                header = self.files["TI-Nspire.hdr"].replace(
                    b"\x80\x2e\x00\x076.40.74",
                    b"\x80\x2e\x00" + bytes([len(version)]) + version.encode(),
                )
                if product == "1C":
                    header = header.replace(b"1D", b"1C").replace(b"\xe1\x00", b"\xe1\x01")
                if product == "1E":
                    header = header.replace(b"1D", b"1E").replace(b"\xe1\x00", b"\xe1\x02")
                files = dict(self.files)
                files["manifest.txt"] = f"# TI-Nspire.{suffix}\n{version}\n".encode()
                files["TI-Nspire.hdr"] = header
                self.path.write_bytes(nested(files))
                update = Update(self.path)
                self.assertEqual((update.version, update.model), (version, model))
                self.assertIn("phoe-os." + suffix, update.resources())
                if suffix != "tco2" or version != "6.40.74":
                    with self.assertRaises(ValueError):
                        Package(self.path)

    def test_unpadded_cx2_version(self) -> None:
        # 6.0.3.374 has no padding after its final field and supplies a
        # short numeric version before the spelling used in the manifest.
        header = self.files["TI-Nspire.hdr"][:-1].replace(
            b"6.40.74", b"6.3.374\x80\x2e\x00\x086.03.374"
        )
        self.files["manifest.txt"] = b"# TI-Nspire.tco2\r\n6.03.374\r\n"
        self.files["TI-Nspire.hdr"] = header
        self.path.write_bytes(nested(self.files))
        self.assertEqual(Update(self.path).version, "6.03.374")
        for bad in (header[:-1], header.replace(b"6.3.374", b"6.4.374")):
            self.files["TI-Nspire.hdr"] = bad
            self.path.write_bytes(nested(self.files))
            with self.assertRaises(ValueError):
                Update(self.path)

    def test_early_cx2_dotted_version(self) -> None:
        self.files["manifest.txt"] = b"# TI-Nspire.tco2\r\n5.00.1683\r\n"
        self.files["TI-Nspire.hdr"] = self.files["TI-Nspire.hdr"].replace(
            b"\x076.40.74", b"\x085.0.1683\x80\x2e\x00\x0a5.0.0.1683"
        )
        self.path.write_bytes(nested(self.files))
        self.assertEqual(Update(self.path).version, "5.00.1683")

    def test_transfer_is_not_an_os_entry(self) -> None:
        update = Update(self.path)
        entry = self.root / "entry.bin"
        entry.write_bytes(
            (struct.pack("<I", 0xE59FF018) * 8 + struct.pack("<I", 0x10000040)).ljust(1024, b"\0")
        )
        report: dict[str, object] = {
            "model": "cx2",
            "product": 0x1D0,
            "os_transfer_progress": 100,
            "stop_reason": "stop-pc",
            "pc": 0x10000000,
            "unsupported_accesses": 0,
        }
        check_entry(report, update, entry)
        for name, bad in (
            ("stop_reason", "guest-time-limit"),
            ("model", "cx2-cas"),
            ("product", 0x1C0),
            ("pc", 0),
            ("unsupported_accesses", 1),
        ):
            with self.assertRaises(ValueError):
                check_entry({**report, name: bad}, update, entry)
        for data in [b"", bytes(1024), entry.read_bytes()[:32].ljust(1024, b"\0")]:
            entry.write_bytes(data)
            with self.assertRaises(ValueError):
                check_entry(report, update, entry)

    def test_installed_nand_without_usb_or_writeback(self) -> None:
        # Synthetic Firebird stand-in. An installed NAND is already provisioned.
        self.files["TI-Nspire.dat"] = b"5000000"
        self.path.write_bytes(nested(self.files))
        update = Update(self.path)
        flash = self.root / "installed.raw"
        with flash.open("wb") as target:
            target.write(model_block()[:2048])
            target.truncate(RAW_BLOCK * BLOCKS)
        rom = self.root / "boot1"
        rom.touch()
        entry = self.root / "entry"
        harness = self.root / "model"
        harness.write_text(
            """#!/usr/bin/env python3
import json, os, struct, sys
from pathlib import Path
a = sys.argv
assert os.environ['PN_NAND_READONLY'] == '1'
assert '--boot1' in a and '--flash' in a and '--send-os' not in a and '--save-flash' not in a
assert '--snapshot-in' not in a and '--load' not in a
target = Path(a[a.index('--dump')+3])
reset = 0x10429EC0 if Path(a[a.index('--boot1')+1]).stat().st_size == 0 else 0x1042AEE0
with target.open('wb') as f:
    f.write(struct.pack('<9I', *([0xE59FF018] * 8), reset))
    f.truncate(5000000)
Path(a[a.index('--summary')+1]).write_text(json.dumps(dict(
    model='cx2', product=0x1D0, stop_reason='stop-pc', pc=0x10000000,
    os_transfer_progress=-2, unsupported_accesses=0,
)))
"""
        )
        harness.chmod(0o700)
        capture(harness, update, rom, flash, entry, installed=True)
        self.assertEqual(entry.stat().st_size, 5000000)
        with self.assertRaises(FileExistsError):
            capture(harness, update, rom, flash, entry, installed=True)
        entry.unlink()
        rom.write_bytes(b"other edition")
        with self.assertRaisesRegex(ValueError, "edition or release"):
            capture(harness, update, rom, flash, entry, installed=True)
        self.assertFalse(entry.exists())
        with flash.open("r+b") as target:
            target.truncate(128 << 20)
        with self.assertRaisesRegex(ValueError, "132 MiB"):
            capture(harness, update, rom, flash, entry, installed=True)

    def test_boot_warning_and_transfer_status_survive_failure(self) -> None:
        harness = self.root / "test"
        harness.write_text(
            """#!/usr/bin/env python3
import json, sys
from pathlib import Path
a = sys.argv
print("Incomplete bootrom dump detected: Booting will fail.")
print("device serial: private")
if '--snapshot-out' in a:
    Path(a[a.index('--snapshot-out')+1]).touch()
else:
    assert '--snapshot-in' in a and '--send-os' in a
Path(a[a.index('--summary')+1]).write_text(json.dumps(dict(
    model='cx2', product=0x1D0, stop_reason='guest-time-limit', pc=0x10001234,
    os_transfer_progress=100, unsupported_accesses=0, machine_resets=1,
)))
"""
        )
        harness.chmod(0o700)
        raw = self.root / "unused"
        target = self.root / "partial"
        with self.assertRaisesRegex(ValueError, "USB progress 100") as caught:
            capture(harness, Update(self.path), raw, raw, target)
        self.assertIn("incomplete Boot ROM", str(caught.exception))
        self.assertNotIn("private", str(caught.exception))
        self.assertFalse(target.exists())

    def test_wrong_class_or_truncation(self) -> None:
        for data in [b"# TI-Nspire.tcc2\n6.40.74", b"", b"# TI-Nspire.tco2\n6.20.333"]:
            self.path.write_bytes(nested({**self.files, "manifest.txt": data}))
            with self.assertRaises(ValueError):
                Package(self.path)

    def test_edition_from_image(self) -> None:
        img = Package(self.path).image
        self.assertEqual((img.product, img.end, img.flags), ("1D", 0x10000400, 24))
        header = self.files["TI-Nspire.hdr"]
        for bad in (
            header.replace(b"1D", b"1C").replace(b"\xe1\x00", b"\xe1\x01"),
            header.replace(b"6.40", b"6.20"),
            header[:-3] + b"\0",
            header[:3] + b"\x80\x1f\0",
        ):
            self.path.write_bytes(nested({**self.files, "TI-Nspire.hdr": bad}))
            with self.assertRaises(ValueError):
                Package(self.path)

    def test_missing_sample(self) -> None:
        bad = nested({"copysamples": b"en/a.tns\n/documents/a.tns\n"})
        self.path.write_bytes(nested({**self.files, "samples.zip": bad}))
        with self.assertRaises(ValueError):
            Package(self.path).resources()

    def test_disks_cannot_be_attached_to_legacy_cas_payload(self) -> None:
        family = self.root / "family.json"
        family.write_text('{"guest":"cx2"}')
        with self.assertRaises(ValueError):
            pack(family, self.path, self.root)
        self.assertFalse((self.root / "payload.pncz.tns").exists())

    def test_blank_and_grown_disk(self) -> None:
        disk = container(
            blank({"phoe-os.tco2": b"a" * (2 << 20), "phoe-embed.zip": b"b" * (1 << 20)})
        )
        self.assertEqual(disk[32:48], CX_PREFIX + bytes([16]))
        grown = grow(disk, 32)
        self.assertEqual(grown[32:48], CX_PREFIX + bytes([32]))
        self.assertEqual(grown[11 * B + 64 : 11 * B + 68], b"MAST")
        index = word(grown, 11 * B + 80)
        root = word(grown, (11 + index) * B + 8)
        self.assertEqual(grown[(11 + root) * B + 64 : (11 + root) * B + 68], b"INDX")
        self.assertEqual(grown[18 * B : 18 * B + 16], disk[18 * B : 18 * B + 16])
