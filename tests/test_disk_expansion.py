"""Write only the growth delta. Recover with the original 12 sectors and unmodified disk."""

import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from grow_disk import B, grow

    from tests.model.disk_pages import compile_manager, package
else:
    from grow_disk import B, grow
    from model.disk_pages import compile_manager, package


class Expansion(unittest.TestCase):
    def test_delta_and_replay(self) -> None:
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            exe = compile_manager(root)
            for cx in (False, True):
                base = root / ("cx" if cx else "cm")
                directory = base / "documents" / "os"
                directory.mkdir(parents=True)
                package(directory / "test.pnos.tns", cx=cx)
                folder = base / "documents" / "boot" / "demo"
                disk = folder / "disk.pnvd.tns"
                moving = folder / "expanding.pnvd.tns"
                log = folder / "expand.pnvd.tns"

                def play(
                    keys: str, base: Path = base, cx: bool = cx, **env: str
                ) -> subprocess.CompletedProcess[str]:
                    return subprocess.run(
                        [exe, base, "cx" if cx else "ok", keys],
                        check=False,
                        env={**os.environ, **env},
                        capture_output=True,
                        text=True,
                        timeout=20,
                    )

                self.assertEqual(int(play("1demo;111").stdout), 0)
                original = disk.read_bytes()
                expected = grow(bytearray(original), 32)
                delta = 16 << 20
                limit = str(delta + 65536)
                self.assertEqual(int(play("m411", PN_STOCK_BYTES=str(delta - 1)).stdout), -1)
                self.assertEqual(disk.read_bytes(), original)
                self.assertFalse(moving.exists())
                result = play("m411", PN_STOCK_BYTES=limit, PN_WRITE_COUNT="1")
                self.assertEqual(int(result.stdout), -1)
                self.assertLess(int(result.stderr.split("written=")[1]), delta + 65536)
                self.assertEqual(disk.read_bytes(), expected)
                disk.write_bytes(original)
                self.assertEqual(play("m411", PN_CUT="expanding").returncode, 97)
                self.assertFalse(disk.exists())
                self.assertEqual(moving.read_bytes(), original)
                self.assertLess(log.stat().st_size, 13 * B)
                # A cut during the append or halfway through the prefix replacement.
                with moving.open("r+b") as stream:
                    stream.seek(len(original))
                    stream.write(expected[len(original) : -3399 if cx else None])
                    if not cx:
                        stream.seek(0)
                        stream.write(expected[: 11 * B + 78])
                self.assertEqual(int(play("1").stdout), 1)
                self.assertEqual(disk.read_bytes(), expected)
                self.assertFalse(log.exists())
                self.assertFalse(moving.exists())
