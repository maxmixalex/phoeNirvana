"""Exercise relocation and journal playback on synthetic, non-bootable media."""

import subprocess
import tempfile
import unittest
from pathlib import Path
from zlib import crc32

from grow_disk import PREFIX, B, check, grow, put, word

ROOT = Path(__file__).resolve().parents[1]


def sample() -> bytearray:
    n = 8192
    buf = bytearray((11 + n) * B)
    uid = PREFIX + b"\x10"

    def emit(lba: int, page: bytearray, offset: int | None = None) -> None:
        if offset is not None:
            check(page, offset)
        buf[lba * B : (lba + 1) * B] = page

    header = bytearray(B)
    header[:8] = b"PNSTX03\x00"
    header[32:48] = uid
    for at, value in [(8, 3), (12, B), (16, B), (20, n), (24, 4), (28, 11 * B), (48, 1)]:
        put(header, at, value)
    emit(0, header, 52)
    master = bytearray(B)
    master[64:68] = b"MAST"
    for at, value in [(68, 0x010D047E), (72, B), (76, n), (80, 3), (84, 6), (96, 2)]:
        put(master, at, value)
    emit(11, master, 108)
    for k in range(2):
        base = 12 + 3 * k
        for j in range(2):
            page = bytearray(B)
            page[:4] = b"IMAP"
            page[20] = k + j + 1
            emit(base + j, page)
        meta = bytearray(B)
        meta[:4] = b"META"
        for at, value in [(16, 1), (20, 4), (24, n - 8), (28, 8), (64, k)]:
            put(meta, at, value)
        emit(base + 2, meta, 60)
        record = bytearray(B)
        record[:8] = b"PNSTJR03"
        record[48:64] = uid
        for at, value in [
            (8, 1),
            (12, B),
            (16, 2 + k),
            (20, 1),
            (24, 2 + k),
            (36, 1),
            (40, B),
            (44, crc32(master)),
        ]:
            put(record, at, value)
        emit(1 + 5 * k, record, 64)
        emit(2 + 5 * k, master)
    buf[-4:] = b"edit"
    return buf


class DiskGrowth(unittest.TestCase):
    def test_copy_and_replay(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            exe = root / "grow"
            subprocess.run(
                [
                    "cc",
                    "-O2",
                    "-Isrc/launcher_v2",
                    "tests/model/grow.c",
                    "src/launcher_v2/disk_grow.c",
                    "legacy/CM24/source/boot/compressed/crc32.c",
                    "-o",
                    exe,
                ],
                cwd=ROOT,
                check=True,
            )
            src = root / "old"
            dst = root / "new"
            original = sample()
            src.write_bytes(original)
            for size in (32, 80):
                subprocess.run([exe, src, str(size), dst], check=True)
                self.assertEqual(src.read_bytes(), original)
                expanded = grow(original, size)
                self.assertEqual(dst.read_bytes(), expanded)
                self.assertEqual(expanded[7 * B : 8 * B], expanded[11 * B : 12 * B])
                self.assertEqual(word(expanded, 11 * B + 76), size * 512)
                self.assertEqual(expanded[(8192 + 11) * B - 4 : (8192 + 11) * B], b"edit")
                original = expanded
                dst.replace(src)
            self.assertNotEqual(subprocess.run([exe, src, "32", dst], check=False).returncode, 0)
            self.assertFalse(dst.exists())
            broken = sample()
            broken[7 * B] ^= 1
            src.write_bytes(broken)
            self.assertNotEqual(subprocess.run([exe, src, "80", dst], check=False).returncode, 0)
            self.assertFalse(dst.exists())
            self.assertEqual(src.read_bytes(), broken)
