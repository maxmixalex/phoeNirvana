"""Real resource round trips plus hostile ZIP and profile-admission boundaries."""
import copy
import io
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest
import warnings
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from lean import resource_profiles as resource


def archive(entries):
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w") as z:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", UserWarning)
            for name, data in entries:
                z.writestr(name, data)
    return stream.getvalue()


class ResourceInventoryTests(unittest.TestCase):
    def test_content_not_filename_and_nested_bounds(self):
        body = archive([("boot2.img", b"ordinary user document"),
                        ("unknown.bin", b"*TIMLP0601opaque"),
                        ("nested.bin", archive([("font", b"OTTOdata")]))])
        rows = resource.inventory_zip(body)["members"]
        self.assertEqual([x["content_kind"] for x in rows],
                         ["UTF8-text", "TI-document", "ZIP-container", "font-signature"])
        self.assertTrue(all(x["default_decision"] == "retain" and not x["optionality_proven"] for x in rows))
        nested = archive([("leaf", b"bytes")])
        for _ in range(6):
            nested = archive([("next", nested)])
        with self.assertRaisesRegex(ValueError, "depth limit"):
            resource.inventory_zip(nested)

    def test_reject_ambiguous_unsafe_and_symlink_members(self):
        for names in [("same", "same"), ("../escape",), ("/absolute",),
                      ("A:/device",), ("dir\\file",), ("a//b",)]:
            with self.subTest(names=names), self.assertRaises(ValueError):
                list(resource.read_members(archive([(x, b"body") for x in names])))
        link = zipfile.ZipInfo("link")
        link.create_system = 3
        link.external_attr = (stat.S_IFLNK | 0o777) << 16
        with self.assertRaisesRegex(ValueError, "symlink"):
            list(resource.read_members(archive([(link, b"target")])) )

    def test_bad_crc_and_unknown_source_rejected(self):
        body = bytearray(archive([("plain", b"unique content")]))
        body[body.index(b"unique content")] ^= 1
        with self.assertRaises(zipfile.BadZipFile):
            list(resource.read_members(body))
        with self.assertRaisesRegex(ValueError, "pinned"):
            resource.source_payload(archive([("resources.zip", b"invented")]))

    def test_regular_input_rejects_symlink_and_fifo(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "source"
            p.write_bytes(b"data")
            (Path(d) / "alias").symlink_to(p)
            with self.assertRaises(OSError):
                resource.regular_bytes(Path(d) / "alias")
            fifo = Path(d) / "fifo"
            os.mkfifo(fifo)
            with self.assertRaisesRegex(ValueError, "regular"):
                resource.regular_bytes(fifo)


@unittest.skipUnless(os.environ.get("PHOE_RESOURCE_SOURCE"),
                     "set PHOE_RESOURCE_SOURCE to the legally acquired pinned PNRS/raw input")
class ActualResourceProfilesTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = Path(os.environ["PHOE_RESOURCE_SOURCE"])
        cls.original = resource.regular_bytes(cls.source)
        cls.raw = resource.source_payload(cls.original)
        cls.tmp = tempfile.TemporaryDirectory(prefix="phoe-real-resources-")
        cls.addClassCleanup(cls.tmp.cleanup)
        cls.base = Path(cls.tmp.name)
        cls.profiles = {name: resource.build(cls.source, cls.base / name, name, sample_policy='retain')
                        for name in resource.PROFILES}

    def test_actual_preservation_and_measured_size(self):
        self.assertEqual((self.base / "Full/phoe-os.tcc2").read_bytes(), self.raw)
        expected = resource.validated_members(self.raw)
        for name in resource.PROFILES:
            directory = self.base / name
            record = resource.verify(directory / "PROFILE.json")
            with zipfile.ZipFile(directory / "phoe-os.tcc2") as z:
                for member in resource.RUNTIME_MEMBERS:
                    self.assertEqual(z.read(member), expected[member])
            self.assertEqual((directory / "phoe-embed.zip").read_bytes(), expected["embedresources.zip"])
            self.assertEqual(len(record["sample_dependency_edges"]), 16)
            self.assertFalse(record["qualification"]["native_ZIPFS_verified"])
            self.assertFalse(record["stock_update_compatible"])
        standard = self.profiles["Standard"]
        self.assertEqual(standard["measurements"]["selected_resource_logical_bytes"], 5_827_138)
        self.assertEqual(standard["measurements"]["resource_logical_bytes_saved"], 10_445_551)
        self.assertEqual((self.base / "Standard/phoe-os.tcc2").read_bytes(),
                         (self.base / "Compact/phoe-os.tcc2").read_bytes())
        self.assertEqual(resource.regular_bytes(self.source), self.original)

    def test_all_nested_resources_and_duplicate_content_inventory(self):
        data = json.loads((self.base / "Standard/INVENTORY.json").read_text())
        counts = {name: sum(x["location"][0] == name and len(x["location"]) == 2
                            for x in data["members"]) for name in resource.RUNTIME_MEMBERS}
        self.assertEqual(counts, {"samples.zip": 33, "resources.zip": 376, "embedresources.zip": 272})
        self.assertTrue(data["duplicate_content"])
        self.assertTrue(all(x["default_decision"] == "retain" for x in data["members"]))

    def test_rebuild_is_deterministic_and_outputs_never_replace(self):
        out = self.base / "repeat"
        resource.build(self.source, out, "Standard", sample_policy='retain')
        for name in ("phoe-os.tcc2", "phoe-embed.zip", "PROFILE.json", "INVENTORY.json"):
            self.assertEqual((out / name).read_bytes(), (self.base / "Standard" / name).read_bytes())
        with self.assertRaises(FileExistsError):
            resource.build(self.source, out, "Full")

    def test_tamper_payload_manifest_and_source_cannot_widen_admission(self):
        out = self.base / "tampered"
        resource.build(self.source, out, "Standard", sample_policy='retain')
        path = out / "PROFILE.json"
        original = path.read_bytes()
        changed = json.loads(original)
        changed["qualification"]["native_ZIPFS_verified"] = True
        path.write_bytes(resource.canonical(changed))
        with self.assertRaisesRegex(ValueError, "source-derived"):
            resource.verify(path)
        path.write_bytes(original)
        payload = out / "phoe-os.tcc2"
        original_payload = payload.read_bytes()
        payload.write_bytes(original_payload[:-1] + bytes([original_payload[-1] ^ 1]))
        with self.assertRaisesRegex(ValueError, "payload changed"):
            resource.import_specs(path)
        payload.write_bytes(original_payload)
        specs = resource.import_specs(path)
        self.assertEqual({x["target"] for x in specs}, {"A:\\phoe-os.tcc2", "A:\\phoe-embed.zip"})
        self.assertTrue(all(x["offset"] == 0 for x in specs))
        fake_source = self.base / "fake"
        fake_source.write_bytes(b"wrong")
        with self.assertRaisesRegex(ValueError, "source file changed"):
            resource.verify(path, source=fake_source)


if __name__ == "__main__":
    unittest.main()
