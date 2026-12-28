"""Create real records, then run the resident C file adapter and crash recovery."""

import os
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from tests.model.disk_pages import ROOT, compile_manager, package
else:
    from model.disk_pages import ROOT, compile_manager, package


class Sparse(unittest.TestCase):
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
