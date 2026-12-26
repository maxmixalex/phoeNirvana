"""Interrupted publication and resource reallocation through Boot Manager."""

import struct
import subprocess
import tempfile
import unittest
import zlib
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from tests.model.disk_pages import compile_manager, identity, package
else:
    from model.disk_pages import compile_manager, identity, package


class ResourceUpgrade(unittest.TestCase):
    def test_recovery_and_different_extents(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            run = compile_manager(root)
            folder = root / "documents/os"
            folder.mkdir(parents=True)
            package(folder / "full.pnos.tns")
            record = root / "documents/boot/example"
            disk = record / "disk.pnvd.tns"
            partial = record / "partial.pnvd.tns"
            old = record / "rollback.pnvd.tns"

            def keys(sequence: str) -> int:
                return int(subprocess.check_output([run, root, "ok", sequence], timeout=15))

            self.assertEqual(keys("1example;111"), 0)
            version, instance = identity(disk)
            self.assertEqual(version, 74)
            # Power loss after publishing the rollback name, before the new disk.
            partial.write_bytes(disk.read_bytes()[:32768])
            disk.rename(old)
            self.assertEqual(keys("!"), 0)
            self.assertEqual(identity(disk), (74, instance))
            self.assertFalse(old.exists())
            self.assertFalse(partial.exists())

            # Each new archive crosses another 496-entry indirect pointer page.
            bigger = folder / "bigger.pnos.tns"
            package(bigger, version=75)
            data = bytearray(bigger.read_bytes())
            body = bytes([75, 3]) * 1050000
            offset = 20 + 16 + 36 * 3
            data[offset:] = body
            struct.pack_into("<II", data, 12, len(body), len(data) - 20)
            for i in (0, 1):
                at = 36 + 36 * i
                struct.pack_into("<III", data, at + 4, len(body), 0, zlib.crc32(body))
            struct.pack_into("<I", data, 32, zlib.crc32(data[36:offset]))
            bigger.write_bytes(data)
            self.assertEqual(keys("m511"), -1)
            self.assertEqual(identity(disk), (75, instance))
            self.assertEqual(keys("m511"), -1)
            self.assertEqual(identity(disk), (74, instance))
            # A bad resource must not publish any part of the new installation.
            data[-1] ^= 1
            bigger.write_bytes(data)
            before = disk.read_bytes()
            self.assertEqual(keys("m511"), -1)
            self.assertEqual(disk.read_bytes(), before)
            self.assertFalse(partial.exists())
            self.assertFalse(old.exists())
