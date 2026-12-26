"""Exercise actual on-device discovery, creation, lifecycle and two-slot state."""

import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import TYPE_CHECKING

from grow_disk import SIZES

if TYPE_CHECKING:
    from tests.model.disk_pages import compile_manager, identity, package
else:
    from model.disk_pages import compile_manager, identity, package


class DiskFamily(unittest.TestCase):
    def test_install(self) -> None:
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            exe = compile_manager(root)
            docs = root / "documents"
            os_dir = docs / "os"
            os_dir.mkdir(parents=True)
            boot = docs / "boot"
            state = boot / "state.pnbr.tns"
            package(os_dir / "a.pnos.tns", mask=1)
            package(os_dir / "b.pnos.tns", mask=3)
            package(os_dir / "c.pnos.tns", cx=True)
            rec = boot / "demo"
            disk = rec / "disk.pnvd.tns"

            def play(keys: str, fault: str = "ok") -> int:
                return int(subprocess.check_output([exe, root, fault, keys], timeout=20))

            self.assertEqual(play("!"), -1)
            self.assertEqual(play("1demo;11", "full"), -1)
            self.assertFalse(rec.exists())
            self.assertEqual(play("1demo;11!"), -1)
            self.assertTrue(disk.is_file())
            self.assertFalse(state.exists())
            self.assertEqual(play("!", "cx"), -1)
            self.assertEqual(play("1"), 0)
            self.assertEqual(play("!"), 0)
            # The read-only system list reuses discovery, including deduplication.
            before = state.read_bytes()
            self.assertEqual(play("g20310m71x"), -1)
            self.assertEqual(state.read_bytes(), before)
            initial = identity(disk)
            self.assertEqual(initial[0], 74)
            with disk.open("rb") as src:
                self.assertIn(bytes([74, 3]) * 100, src.read(131072))
            self.assertEqual(play("m2main;!"), -1)
            rec = boot / "main"
            disk = rec / "disk.pnvd.tns"
            self.assertEqual(identity(disk), initial)
            self.assertEqual(play("!"), 0)
            (rec / "nest" / "queue.tns").write_bytes(b"queued")
            (rec / "ndless" / "lib").mkdir()
            (rec / "ndless" / "lib" / "test.tns").write_bytes(b"copy")
            self.assertEqual(play("m3other;!"), -1)
            other = boot / "other"
            self.assertEqual((other / "ndless" / "lib" / "test.tns").read_bytes(), b"copy")
            self.assertFalse(list((other / "nest").iterdir()))
            self.assertNotEqual(identity(other / "disk.pnvd.tns"), initial)
            for cancel in ("0", "2", "10", "12"):
                self.assertEqual(play(f"[other]m8{cancel}"), -1)
                self.assertTrue(other.exists())
            self.assertEqual(play("[other]m811"), -1)
            self.assertFalse(other.exists())
            self.assertTrue(disk.exists())
            self.assertTrue((os_dir / "a.pnos.tns").is_file())
            self.assertTrue((rec / "nest" / "queue.tns").is_file())
            self.assertEqual(play("m61"), -1)
            self.assertEqual(identity(disk), initial)
            package(os_dir / "old.pnos.tns", version=72)
            self.assertEqual(play("m511"), -1)
            self.assertEqual(identity(disk), (72, initial[1]))
            self.assertEqual(play("m511"), -1)
            self.assertEqual(identity(disk), initial)
            self.assertEqual(play("m411"), -1)
            self.assertEqual(play("!"), 1)
            self.assertEqual(identity(disk), initial)
            self.assertEqual(play("g110!"), -1)
            self.assertEqual(play("!"), -1)
            # Tearing the more recent preference leaves the old slot usable.
            with state.open("r+b") as out:
                out.seek(2048)
                out.write(b"bad")
            self.assertEqual(play("!"), 1)
            state.unlink()
            self.assertEqual(play("!"), -1)
            self.assertEqual(play("1"), 1)
            outside = docs / "outside.tns"
            outside.write_bytes(b"keep")
            (rec / "nest" / ("z" * 150)).write_bytes(b"packed")
            self.assertEqual(play("m811"), -1)
            self.assertFalse(rec.exists())
            self.assertEqual(outside.read_bytes(), b"keep")
            for slot, mib in enumerate(SIZES):
                self.assertEqual(play(f"1demo;1{slot + 1}1", "cx"), slot)
                self.assertEqual(
                    (boot / "demo" / "disk.pnvd.tns").stat().st_size, (mib << 20) + 22528
                )
                self.assertEqual(play("m811", "cx"), -1)

    def test_systems_and_removal(self) -> None:
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            exe = compile_manager(root)
            docs = root / "documents"
            images = docs / "os"
            images.mkdir(parents=True)

            def trace(keys: str) -> str:
                result = subprocess.run(
                    [exe, root, "ok", keys],
                    env={**os.environ, "PN_TRACE": "1"},
                    check=True,
                    capture_output=True,
                    text=True,
                    timeout=20,
                )
                self.assertEqual(int(result.stdout), -1)
                return result.stderr

            self.assertIn("No supported OS in os/.", trace("g200x"))
            package(images / "full.pnos.tns")
            package(images / "lite.pnos.tns", mask=1)
            package(images / "cx.pnos.tns", cx=True)
            package(images / "older.pnos.tns", version=72)
            result = trace("g[Operating Systems]00x")
            self.assertIn("Settings |  | ", result)
            self.assertCountEqual(
                [line for line in result.splitlines() if line.startswith("OS ")],
                ["OS 6.4.0.72 CAS", "OS 6.4.0.74 CAS"],
            )
            stem = "abcdefghijklmnopqrstuvwx"
            trace(f"1{stem};11x")
            folder = docs / "boot" / stem
            cancelled = trace("m812x")
            self.assertIn("Please Confirm Again", cancelled)
            self.assertIn(f"\nboot/{stem}/\n", cancelled)
            self.assertIn("the disk, documents, Ndless and Nest.", cancelled)
            self.assertNotIn("Deleting Boot Record", cancelled)
            self.assertTrue(folder.exists())
            done = trace("m811x")
            self.assertIn(f"Deleting Boot Record | boot/{stem}/ | x", done)
            self.assertFalse(folder.exists())
