"""Resolve the About PNPI import across host catalog and optimizer changes."""

import struct
import unittest

from cx_guest.boot import BASE
from guest_about import identity_validator


class ValidatorLocation(unittest.TestCase):
    @staticmethod
    def image(entry: int, distance: int, load: int) -> bytearray:
        data = bytearray(0x16FE000)
        struct.pack_into("<II", data, entry, 0xE92D4070, 0xE2504000)
        pool = entry + distance
        struct.pack_into("<II", data, pool, 0x49504E50, 0x00400001)
        for index in (0, 1):
            pc = entry + load + index * 16
            struct.pack_into("<I", data, pc, 0xE59F3000 | (pool + index * 4 - pc - 8))
        return data

    def test_seed_and_rebuilt_power_slots(self) -> None:
        for cx, entry, distance, load in (
            (False, 0x16FD434, 0x114, 24),
            (True, 0x15363A8, 0x114, 16),
            (False, 0x16FD3F8, 0x104, 16),
            (True, 0x15364F4, 0x114, 16),
        ):
            with self.subTest(cx=cx, entry=entry):
                data = self.image(entry, distance, load)
                self.assertEqual(identity_validator(data, cx), BASE + entry)
                with self.assertRaises(ValueError):
                    identity_validator(data, not cx)
                data[entry + load + 16] ^= 4
                with self.assertRaises(ValueError):
                    identity_validator(data, cx)

    def test_duplicate_literals_or_entry(self) -> None:
        entry = 0x16FD3F8
        for source in (entry, entry + 0x104):
            data = self.image(entry, 0x104, 16)
            data[entry - 32 : entry - 24] = data[source : source + 8]
            with self.assertRaises(ValueError):
                identity_validator(data, False)
