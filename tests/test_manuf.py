"""Local CX II model inputs, using only synthetic page contents and sparse files."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock

from cx_guest.package import Package
from prepare_cx2 import BLOCK, BLOCKS, PAGE, RAW_PAGE, create, model_block, model_header, read_manuf


def logical(header: bytes) -> bytes:
    return header.ljust(PAGE, b"\xff") + b"".join(bytes([i]) * PAGE for i in range(1, 64))


class Manuf(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.source = Path(tmp.name) / "local.img"

    def test_anonymous_board_descriptors(self) -> None:
        for flag in (False, True):
            block = model_block(language="EN", captivate=flag)
            self.assertEqual(len(block), BLOCK)
            self.assertIn(b"\x53\x0d\x03en\0", block)
            self.assertIn(b"\x54\x0d\x04" + int(flag).to_bytes(4, "big"), block)
            end = 6 + int.from_bytes(block[2:6], "big")
            self.assertEqual(block[end : end + 2], b"\xff\xf0")
            self.assertEqual(block[end + 2 :], b"\xff" * (BLOCK - end - 2))
            self.source.write_bytes(block)
            self.assertEqual(read_manuf(self.source), block)
        with self.assertRaises(ValueError):
            model_block(language="invalid")

    def test_duplicate_product_after_hardware_is_rejected(self) -> None:
        fields = b"\x51\x02\x00\x1d\x54\x04\0\0\0\0\x51\x02\x00\x1c"
        self.source.write_bytes(logical(b"\x50\x0e" + len(fields).to_bytes(2, "big") + fields))
        with self.assertRaisesRegex(ValueError, "product"):
            read_manuf(self.source)

    def test_page_layouts_and_full_images(self) -> None:
        block = logical(model_header())
        raw = b"".join(
            block[i : i + PAGE] + b"\xee" * (RAW_PAGE - PAGE) for i in range(0, BLOCK, PAGE)
        )
        for first in (block, raw):
            with self.subTest(bytes_per_block=len(first)):
                self.source.write_bytes(first)
                self.assertEqual(read_manuf(self.source), block)
                with self.assertRaisesRegex(ValueError, "--nand"):
                    read_manuf(self.source, whole=True)
                with self.source.open("ab") as f:
                    f.write(b"outside block zero")
                    f.truncate(len(first) * BLOCKS)
                self.assertEqual(read_manuf(self.source, whole=True), block)
                self.assertEqual(read_manuf(self.source), block)
                with self.source.open("rb") as f:
                    self.assertEqual(f.read(len(first)), first)
                    self.assertEqual(f.read(18), b"outside block zero")

    def test_variable_width_fields_and_order(self) -> None:
        # 8-, 16- and 32-bit length encodings. The first unrelated field is skipped.
        fields = b"\x53\x01\x00\x54\x0d\x04\x01\x02\x03\x04\x51\x0e\x00\x02\x00\x1d"
        data = logical(b"\x50\x0f" + len(fields).to_bytes(4, "big") + fields)
        self.source.write_bytes(data)
        self.assertEqual(read_manuf(self.source), data)

    def test_wrong_model_stops_before_launch(self) -> None:
        wrong = model_header().replace(b"\x00\x1d", b"\x00\x1c")
        self.source.write_bytes(logical(wrong))
        self.assertEqual(read_manuf(self.source, cas=True), logical(wrong))
        exact = model_header(exact=True)
        self.assertEqual(model_block(exact=True)[: len(exact)], exact)
        self.assertIn(b"\x00\x1e", exact)
        self.source.write_bytes(logical(exact))
        self.assertEqual(read_manuf(self.source, exact=True), logical(exact))
        with self.assertRaises(ValueError):
            read_manuf(self.source)
        with self.assertRaises(ValueError):
            read_manuf(self.source, cas=True)
        output = self.source.with_name("output.img")
        package = Mock(spec=Package)
        with self.assertRaisesRegex(ValueError, "non-CAS"):
            create(self.source.with_name("missing-harness"), package, output, self.source)
        package.get.assert_not_called()
        self.assertFalse(output.exists())

    def test_invalid_or_missing_fields(self) -> None:
        for header in (
            b"\xff" * PAGE,
            b"\x40" + model_header()[1:],
            b"\x50\x04\x51\x02\x00\x1d",
            b"\x50\x05\x51\x02\x00\x1d\x54",
            b"\x50\x06\x51\x02\x00\x1d\x54\x0f",
            b"\x50\x07\x51\x02\x00\x1d\x54\x01\x00",
            b"\x50\x09\x51\x02\x00\x1d\x54\x04\x00\x00\x00",
            b"\x50\x0f\xff\xff\xff\xff",
        ):
            with self.subTest(header=header[:16]):
                self.source.write_bytes(logical(header))
                with self.assertRaises(ValueError):
                    read_manuf(self.source)

    def test_incomplete_image_is_not_a_logical_block(self) -> None:
        for size in (BLOCK - 1, BLOCK + 1, BLOCK * BLOCKS - 1):
            with self.source.open("wb") as f:
                f.write(model_header())
                f.truncate(size)
            with self.assertRaises(ValueError):
                read_manuf(self.source)
