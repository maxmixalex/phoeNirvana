"""Create real records, then run the resident C file adapter and crash recovery."""

import os
import struct
import subprocess
import tempfile
import unittest
import zlib
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from tests.model.disk_pages import ROOT, compile_manager, package
else:
    from model.disk_pages import ROOT, compile_manager, package


class Sparse(unittest.TestCase):
    def test_repack_and_recovery(self) -> None:
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            exe = compile_manager(root)
            for family in ("cm", "cx"):
                base = root / family
                osdir = base / "documents/os"
                osdir.mkdir(parents=True)
                package(osdir / "a.pnos.tns", cx=family == "cx")
                folder = base / "documents/boot/demo"
                disk = folder / "disk.pnvd.tns"
                tmp = folder / "partial.pnvd.tns"
                old = folder / "rollback.pnvd.tns"

                def play(
                    keys: str,
                    expected: int = -1,
                    base: Path = base,
                    family: str = family,
                    **env: str,
                ) -> str:
                    result = subprocess.run(
                        [exe, base, family, keys],
                        check=False,
                        env={**os.environ, "PN_TRACE": "1", **env},
                        text=True,
                        capture_output=True,
                    )
                    self.assertEqual(
                        result.returncode or int(result.stdout), expected, result.stderr
                    )
                    return result.stderr

                # The progress ceiling is the actual file size, including map banks
                # and the journal home, even if the logical limit is much larger.
                trace = play("1demo;1621", 1, PN_STOCK_BYTES="6000000")
                original = disk.read_bytes()
                self.assertIn(f"progress_bytes={len(original)}", trace)
                self.assertIn(
                    f"setup_writes={(len(original) + 65535) // 65536} setup_bytes={len(original)}",
                    trace,
                )
                self.assertIn(f"Disk size = {len(original) / (1 << 20):.2f} / 32 MiB", play("m7"))
                self.assertIn("Host storage low", play("12", PN_STOCK_BYTES="512000"))
                self.assertEqual(
                    play("11", 1, PN_STOCK_BYTES="512000").count("Host storage low"), 1
                )
                fixed = "m[Sparse Disk][Convert to Fixed]1"
                sparse = "m[Virtual Disk][Convert to Sparse]1"
                reclaim = "m[Sparse Disk][Reclaim Free Space]1"
                self.assertIn("Not enough space", play(fixed, PN_STOCK_BYTES="7000000"))
                self.assertIn("Disk unchanged", play(fixed, PN_FAIL_WRITE_AFTER="200000"))
                self.assertEqual(disk.read_bytes(), original)
                self.assertFalse(tmp.exists() or old.exists())
                play(fixed, 91, PN_CUT="rollback")
                self.assertTrue(old.exists() and tmp.exists() and not disk.exists())
                play("1", 1)
                self.assertEqual(disk.read_bytes(), original)
                self.assertFalse(tmp.exists() or old.exists())
                play(fixed, 92, PN_CUT="publish")
                self.assertTrue(old.exists() and disk.exists() and not tmp.exists())
                complete = disk.read_bytes()
                self.assertEqual(len(complete), (32 << 20) + 22528)
                # A complete header does not authorize deleting the only complete disk.
                disk.write_bytes(complete[:-1])
                play("")
                self.assertEqual(old.read_bytes(), original)
                disk.write_bytes(complete)
                play("1", 1)
                self.assertFalse(old.exists())
                # Discard nonzero, stale data in a wholly unused REL extent.
                with disk.open("r+b") as stream:
                    stream.seek(24576 + 199 * 65536)
                    stream.write(b"deleted")
                fixed_data = disk.read_bytes()
                self.assertIn("Disk unchanged", play(sparse, PN_NO_TRUNCATE="1"))
                self.assertIn("Not enough space", play(sparse, PN_STOCK_BYTES="100000"))
                self.assertEqual(disk.read_bytes(), fixed_data)
                play(sparse, 103, PN_CUT="torn-plan")
                self.assertEqual(disk.read_bytes(), fixed_data)
                for name, status in [
                    ("torn-redo", 103),
                    ("torn-block", 103),
                    ("torn-map", 103),
                    ("packing", 98),
                    ("redo", 99),
                    ("pack-write", 100),
                    ("packed", 101),
                    ("trim", 102),
                ]:
                    disk.write_bytes(fixed_data)
                    play(sparse, status, PN_CUT=name, PN_STOCK_BYTES="155648")
                    self.assertFalse(disk.exists() or tmp.exists() or old.exists())
                    self.assertEqual((folder / "pack.pnvd.tns").stat().st_size, 144 * 1024)
                    play("1", 1)
                    self.assertEqual(disk.read_bytes(), original)
                    self.assertFalse((folder / "pack.pnvd.tns").exists())
                disk.write_bytes(fixed_data)
                play(sparse, PN_STOCK_BYTES="155648")
                self.assertEqual(disk.read_bytes(), original)
                self.assertIn("No free blocks", play(reclaim))
                bloated = bytearray(original + bytes([0xCC]) * 65536)
                for bank in (24576, 28672):
                    used = struct.unpack_from("<I", bloated, bank + 4)[0]
                    struct.pack_into("<I", bloated, bank + 4, used + 1)
                    struct.pack_into("<H", bloated, bank + 8 + 199 * 2, used + 1)
                    crc = zlib.crc32(bloated[bank : bank + 4092])
                    struct.pack_into("<I", bloated, bank + 4092, crc)
                disk.write_bytes(bloated)
                play(reclaim, PN_FAIL_WRITE_AFTER="8100")
                self.assertEqual(disk.read_bytes(), bloated)
                # Release a tail-only hole with less than one block free.
                play(reclaim, PN_STOCK_BYTES="16384", PN_FAIL_WRITE_AFTER="24000")
                self.assertEqual(disk.read_bytes(), original)
                # Exchange the first live physical slot and the unused one.
                # Recovery must refill slot 1 from the last live block.
                for bank in (24576, 28672):
                    struct.pack_into("<H", bloated, bank + 8, used + 1)
                    struct.pack_into("<H", bloated, bank + 8 + 199 * 2, 1)
                    struct.pack_into(
                        "<I", bloated, bank + 4092, zlib.crc32(bloated[bank : bank + 4092])
                    )
                bloated[32768:98304], bloated[-65536:] = bloated[-65536:], bloated[32768:98304]
                for name, status in [
                    ("torn-block", 103),
                    ("torn-map", 103),
                    ("pack-write", 100),
                    ("packed", 101),
                    ("trim", 102),
                ]:
                    disk.write_bytes(bloated)
                    play(reclaim, status, PN_STOCK_BYTES="16384", PN_CUT=name)
                    self.assertEqual((folder / "pack.pnvd.tns").stat().st_size, 12288)
                    play("1", 1)
                    self.assertEqual(disk.read_bytes(), original)

    def test_resident_and_manager(self) -> None:
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            exe = compile_manager(root)
            volume = root / "volume"
            (root / "pn_sparse_bind.h").write_text(
                "/* Native stubs are declared by sparse_volume.c */"
            )
            subprocess.run(
                [
                    "cc",
                    "-Wall",
                    "-Werror",
                    "-O2",
                    "-std=c11",
                    "-DPNR_PHYSICAL31",
                    "-DPN_RESIDENT_FORMAT3",
                    f"-I{root}",
                    "-Isrc/stock_container",
                    "tests/model/sparse_volume.c",
                    "src/stock_container/pnsc_transaction.c",
                    "-o",
                    volume,
                ],
                cwd=ROOT,
                check=True,
            )
            for family in ("cm", "cx"):
                base = root / family
                documents = base / "documents"
                osdir = documents / "os"
                osdir.mkdir(parents=True)
                package(osdir / "a.pnos.tns", cx=family == "cx")
                folder = documents / "boot" / "demo"
                disk = folder / "disk.pnvd.tns"

                def play(keys: str, base: Path = base, family: str = family, **env: str) -> int:
                    result = subprocess.run(
                        [exe, base, family, keys],
                        check=False,
                        env={**os.environ, **env},
                        text=True,
                        capture_output=True,
                    )
                    return result.returncode or int(result.stdout)

                self.assertEqual(play("1demo;1611", PN_STOCK_BYTES="6000000"), 0)
                original = disk.read_bytes()
                self.assertLess(len(original), 5 << 20)
                self.assertEqual(original[56:64], b"PNVS0001")
                for free, stop in [
                    (320, 0),
                    (256, 0),
                    (288, 0),
                    *((512, x) for x in (1, 16, 17, 18, 19, 34, 35, 36)),
                ]:
                    disk.write_bytes(original)
                    subprocess.run([volume, disk, str(free), str(stop)], check=True)
                    self.assertEqual(play("1"), 0)
                disk.write_bytes(original)
                self.assertEqual(play("m441", PN_CUT="expanding"), 97)
                self.assertEqual(play("1"), 4)
                large = disk.read_bytes()
                self.assertLessEqual(len(large) - len(original), 2 * 65536)
                self.assertEqual(struct.unpack_from("<I", large, 20)[0], 40960)
                self.assertEqual(play("m3copy;"), -1)
                clone = folder.parent / "copy" / disk.name
                self.assertEqual(clone.read_bytes()[24576:], large[24576:])
                subprocess.run([volume, disk, "320", "0"], check=True)
                self.assertEqual(clone.read_bytes()[24576:], large[24576:])
                self.assertEqual(play("3fixed;11"), -1)
                subprocess.run(
                    [volume, folder.parent / "fixed" / disk.name, "320", "0"], check=True
                )
