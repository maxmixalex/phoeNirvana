"""Synthetic manufacturing data and update headers. No physical dumps required."""

import io
import struct
import unittest
import zipfile

from phoeplatform.board import (
    identify_package,
    identify_raw,
    identify_word,
    inspect_board,
    inspect_report,
    route,
)


def manuf(product: int = 0x10, flags: int = 0x185) -> bytes:
    image = bytearray(4096)
    struct.pack_into("<I", image, 0, 0x796EB03C)
    struct.pack_into("<HH", image, 0x804, product, 2)
    struct.pack_into("<III4H", image, 0x818, 0x4C9E5F91, flags, 76, 320, 240, 16, 1)
    cfg = 0xFE018011 if product in (0x11, 0x12) else 0xFC018012
    struct.pack_into("<7I", image, 0x82C, 0x320000, 0x20000, 0x2C0000, 0x400000, 0x561002, cfg, 2)
    return bytes(image)


def guest_update(suffix: str) -> bytes:
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w") as archive:
        archive.writestr("manifest.txt", f"# TI-Nspire.{suffix} \r\n6.40.74 \r\n")
    return output.getvalue()


class BoardTests(unittest.TestCase):
    def test_report(self) -> None:
        m = manuf()
        d = bytearray(192)
        struct.pack_into("<4s7I", d, 0, b"PNBI", 1, 0x103B1860, 28, 2023, 0, 2, 0x101)
        struct.pack_into("<3I", d, 32, 0x2632014C, 0x0402093F, 0x00EF7800)
        d[56:60], d[60:64], d[64:184] = m[:4], m[0x804:0x808], m[0x818:0x890]
        report = inspect_report(bytes(d))
        self.assertEqual(report["guest_model"], "cx2")
        self.assertEqual(report["device"]["scan"], [240, 320])
        self.assertEqual(report["device"]["ppl"], 320)
        self.assertEqual(report["device"]["layout"], "x*240+y")
        for image in (d[:-1], d + b"x", bytes(192)):
            with self.assertRaises(ValueError):
                inspect_report(bytes(image))
        with self.assertRaises(ValueError):
            inspect_report(bytes(d), identify_word(0x103B1E60))
        with self.assertRaises(ValueError):
            inspect_report(bytes(d), guest=identify_word(0x1042AEE0))

    def test_cx_word_and_packages(self) -> None:
        board = inspect_board(manuf())
        self.assertEqual((board.model, board.hardware, board.ram_mib), ("cx", "W", 64))
        stock = identify_raw(bytes(32) + struct.pack("<I", 0x103B1860))
        guest = identify_word(0x10429EC0)
        self.assertEqual(stock.version, "4.5.0.1180")
        self.assertEqual(guest.version, "6.4.0.74")
        self.assertEqual(route(board, stock, guest)["guest_model"], "cx2")
        s = identify_package(b"TI-Nspire.tco 4.50.1180 1234 0\n")
        g = identify_package(guest_update("tco2"))
        self.assertEqual((s.version, g.version), (stock.version, guest.version))
        self.assertEqual(route(board, s, g)["guest_model"], "cx2")

    def test_oob_and_nonidentifying_bytes(self) -> None:
        # Keep the exact feature word across spare-area removal. Bit 9 has
        # no assigned board profile, including when added to the W flags.
        for flags, hardware in ((0x185, "W"), (0x385, "unknown"), (0x205, "unknown")):
            with self.subTest(flags=hex(flags)):
                image = manuf(flags=flags)
                raw = image[:2048] + b"\xff" * 64 + image[2048:]
                board = inspect_board(raw)
                self.assertEqual(board.spare_bytes_per_page, 64)
                self.assertEqual(board.features, flags)
                self.assertEqual(board.hardware, hardware)
                self.assertEqual(board.partitions["boot2"], 0x20000)
                self.assertEqual(board, inspect_board(raw[:4] + b"x" * 2044 + raw[2048:]))
                self.assertEqual(inspect_board(image).hardware, hardware)

    def test_independent_os_and_lcd(self) -> None:
        for flags, hardware in [(5, "A"), (0x85, "J"), (0x185, "W")]:
            board = inspect_board(manuf(flags=flags))
            self.assertEqual(board.hardware, hardware)
            self.assertEqual(route(board, identify_word(0x103B18E0))["guest_model"], "cx2")

    def test_no_family_substitution(self) -> None:
        board = inspect_board(manuf())
        for suffix in ("tct2", "tcc2"):
            with self.assertRaisesRegex(ValueError, "guest image"):
                route(board, guest=identify_package(guest_update(suffix)))
        with self.assertRaisesRegex(ValueError, "stock image"):
            route(board, identify_word(0x103B1E60))
        with self.assertRaisesRegex(ValueError, "stock image"):
            route(board, identify_word(0x102DBF20))

    def test_cm_cas(self) -> None:
        board = inspect_board(manuf(0x11, 5))
        self.assertEqual(board.ram_mib, 32)
        self.assertEqual(
            route(board, identify_word(0x102DC6B0), identify_word(0x1042AEE0))["guest_model"],
            "cx2-cas",
        )

    def test_missing_fields(self) -> None:
        for bad in (bytes(4096), manuf()[:0x847], manuf(0x1C)):
            with self.assertRaises(ValueError):
                inspect_board(bad)
        with self.assertRaises(ValueError):
            identify_raw(bytes(0x23))
        with self.assertRaises(ValueError):
            identify_package(b"random prefix TI-Nspire.tco 4.50.1180")
