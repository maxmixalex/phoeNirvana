"""Synthetic legacy NAND codes and a relocated, in-memory FlashFX table."""

import unittest
from mmap import mmap
from struct import pack_into

from nand.inspect_raw import BBM_MAGIC, MAIN, PPB, ecc, mounted_pairs


class NandInspect(unittest.TestCase):
    def test_layouts(self) -> None:
        # Reference vectors from Firebird's ecc_calculate and pnva_ecc256.
        page = bytes((i * i + 31 * i + 7) % 251 for i in range(512))
        self.assertEqual(ecc(page), bytes.fromhex("959669"))
        self.assertEqual(ecc(page[:256]), bytes.fromhex("0cfff3"))
        self.assertEqual(ecc(page[256:]), bytes.fromhex("669667"))
        self.assertEqual(ecc(bytes(511) + b"\x80"), bytes.fromhex("555555"))
        self.assertEqual(ecc(bytes(255) + b"\x80"), bytes.fromhex("555557"))

    def test_mounted_mapping(self) -> None:
        origin = 0x10000000
        lower, bbm, table, pos = 0x80, 0x200, 0x600, 0x900
        page = BBM_MAGIC.ljust(MAIN, b"\xff")
        with mmap(-1, 8192) as ram:
            ram[pos : pos + MAIN] = page
            # A cached page by itself does not prove a mapping is in use.
            self.assertIsNone(mounted_pairs(ram, 32, page))
            pack_into("<I", ram, lower + 8, origin + bbm)
            pack_into("<III", ram, lower + 0x10, 992, 969, MAIN * PPB)
            pack_into("<IH", ram, bbm + 0x14, origin + table, 2)
            pack_into("<III", ram, bbm + 0x34, origin + pos, 0, origin + lower)
            pack_into("<4H", ram, table, 12, 989, 88, 988)
            self.assertEqual(mounted_pairs(ram, 32, page), [(44, 1021), (120, 1020)])
            pack_into("<H", ram, table + 6, 0)
            self.assertIsNone(mounted_pairs(ram, 32, page))
