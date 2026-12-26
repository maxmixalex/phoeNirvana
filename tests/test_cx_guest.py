"""Build CX II guest inputs entirely from synthetic files."""

import io
import tempfile
import unittest
import zipfile
from pathlib import Path

from cx_guest.factory import blank, container
from cx_guest.package import RESOURCES, Package
from grow_disk import CX_PREFIX, B, grow, word
from prepare_cx2 import create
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
