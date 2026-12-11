"""Reject overlaps and ambiguous physical layouts before a native image is used."""
import copy
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import si34_nest_layout as layout


class NestLayoutTests(unittest.TestCase):
    def setUp(self):
        self.banks = layout.page_banks(0x11543000, 388)
        self.rows = [{'pa': x} for x in layout.page_addresses(self.banks)]

    def verify(self, rows=None, banks=None, end=0x1170b000):
        return layout.verify_mapping(self.rows if rows is None else rows,
            self.banks if banks is None else banks, 0x11543000, end)

    def test_fixed_module_gap_is_never_mapped_as_a_resident_page(self):
        self.assertEqual(self.verify(), 0x116c2000)
        self.assertFalse(any(0x116c2000 <= r['pa'] < 0x11706000 for r in self.rows))
        self.assertEqual(self.rows[-1]['pa'] + 4096, 0x1170b000)
        self.assertEqual(layout.final_extent(0x11706000), 0x1170b000)

    def test_overlap_missing_duplicate_and_reordered_pages_are_rejected(self):
        cases = []
        r = copy.deepcopy(self.rows); r[383]['pa'] = 0x116c2000; cases.append(r)
        r = copy.deepcopy(self.rows); r.pop(); cases.append(r)
        r = copy.deepcopy(self.rows); r[-1] = dict(r[-2]); cases.append(r)
        cases.append(list(reversed(self.rows)))
        for rows in cases:
            with self.subTest(rows=rows[-1]), self.assertRaises(ValueError):
                self.verify(rows=rows)

    def test_foreign_bank_declaration_and_reservation_are_rejected(self):
        b = copy.deepcopy(self.banks); b[1]['physical_start'] -= 4096
        with self.assertRaises(ValueError): self.verify(banks=b)
        with self.assertRaises(ValueError): self.verify(end=0x1170a000)

    def test_unknown_table_count_and_module_extents_are_rejected(self):
        for start, count in ((0x11544000, 388), (0x11543000, 387),
                             (0x11543000, 389), (True, 388), (0x11543000, True)):
            with self.subTest(start=start, count=count), self.assertRaises(ValueError):
                layout.page_banks(start, count)
        for end in (0x11705000, 0x11707000):
            with self.assertRaises(ValueError): layout.final_extent(end)


if __name__ == '__main__':
    unittest.main()
