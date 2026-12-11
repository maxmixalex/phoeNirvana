"""Keep pre-entry capacity binding out of code/module gaps and wrong layouts."""
from pathlib import Path
import sys
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
from si34_capacity_spans import check_capacity_spans

class CapacitySpansTests(unittest.TestCase):
    scalar=[0x1538d48,0x1538d60,0x16c3300]
    def test_original_and_fixed_nest_banks(self):
        check_capacity_spans(self.scalar,0x15f5000,0x16fe000)
        check_capacity_spans(self.scalar,0x15f5000,0x170b000,True)
        check_capacity_spans(self.scalar,0x170a67c,0x170b000,True)
    def test_tail_requires_nest_and_exact_extent(self):
        for size,nest in ((0x170b000,False),(0x170c000,True),(0x170a000,True)):
            with self.subTest(size=size,nest=nest),self.assertRaises(ValueError):
                check_capacity_spans(self.scalar,0x170a67c,size,nest)
    def test_identity_rejects_module_gap_and_page_crossing(self):
        for addr in (0x16c2000,0x16fe000,0x1538000,0x170aff0,0x170b000,0x170a67d):
            with self.subTest(addr=addr),self.assertRaises(ValueError):
                check_capacity_spans(self.scalar,addr,0x170b000,True)
    def test_overlap_foreign_scalar_and_ambiguous_types(self):
        for scalars,identity in ((self.scalar,self.scalar[0]),([0x170a000,*self.scalar[1:]],0x170a67c),
              ([self.scalar[0],self.scalar[0],self.scalar[2]],0x170a67c),([True,*self.scalar[1:]],0x170a67c),
              (self.scalar,True),(self.scalar[:2],0x170a67c)):
            with self.subTest(scalars=scalars,identity=identity),self.assertRaises(ValueError):
                check_capacity_spans(scalars,identity,0x170b000,True)

if __name__=='__main__':unittest.main()
