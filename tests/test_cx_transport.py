"""Check model transport boundaries without reading any private media."""

import io
import unittest

from cx_guest.boot import branch
from cx_guest.transport import HEADER, MAGIC, PAGE, Local, exchange


def packet(seq: int, op: int, start: int = 0, count: int = 0) -> bytes:
    return HEADER.pack(MAGIC, 1, seq, op, start, count, count * PAGE, 0)


class Transport(unittest.TestCase):
    def test_last_page(self) -> None:
        image = io.BytesIO(bytes(3 * PAGE))
        last = bytes(range(256)) * 8
        data = packet(1, 4) + packet(2, 2, 2, 1) + last + packet(3, 1, 2, 1)
        out = io.BytesIO()
        counts = exchange(io.BytesIO(data), out, Local(image), 3)
        self.assertEqual(counts, {"status": 1, "write": 1, "read": 1})
        self.assertEqual(image.getvalue(), bytes(2 * PAGE) + last)
        self.assertEqual(out.getvalue()[3 * HEADER.size :], last)

    def test_bad_payloads_never_reach_volume(self) -> None:
        for msg in (
            packet(1, 2, 0, 1) + b"short",
            packet(1, 2, 3, 1) + bytes(PAGE),
            packet(1, 3, 0, 1),
            packet(2, 2, 1, 1),
        ):
            image = io.BytesIO(bytes(3 * PAGE))
            with self.assertRaises((ValueError, EOFError)):
                exchange(io.BytesIO(msg), io.BytesIO(), Local(image), 3)
            self.assertEqual(image.getvalue(), bytes(3 * PAGE))

    def test_branch_limits(self) -> None:
        self.assertEqual(branch(0x10000000, 0x10000000), 0xEAFFFFFE)
        self.assertEqual(branch(0x10000000, 0x10000008, True), 0xEB000000)
        for dest in (0x10000002, 0x12000008):
            with self.assertRaises(ValueError):
                branch(0x10000000, dest)
