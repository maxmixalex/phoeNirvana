import struct
import sys
import unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
from si34_resident_state import walk_heap

class HeapProof(unittest.TestCase):
    def setUp(self):
        self.data=bytearray(128)
        struct.pack_into('<4I',self.data,0,0x314b4c42,32,1,0xffffffff)
        struct.pack_into('<4I',self.data,48,0x314b4c42,64,0,0)
        self.stats=dict(heap_live=32,heap_blocks=2,heap_peak=48,heap_blocks_peak=3)
    def check(self):return walk_heap(self.data,0x11003030,self.stats)
    def test_only_allocated_payload_starts(self):
        j=self.check();self.assertEqual(j['allocated_payload_starts'],[0x11003040])
        self.assertEqual(j['free_payload_bytes'],64)
        self.assertNotIn(0x11003080,j['allocated_payload_starts'])
    def test_backlink_corruption(self):
        struct.pack_into('<I',self.data,60,16)
        with self.assertRaises(ValueError):self.check()
    def test_oversized_block(self):
        struct.pack_into('<I',self.data,4,128)
        with self.assertRaises(ValueError):self.check()
    def test_statistics_mismatch(self):
        for name,value in [('heap_live',31),('heap_blocks',3),('heap_peak',16),('heap_blocks_peak',1)]:
            with self.subTest(name=name):
                old=self.stats[name];self.stats[name]=value
                with self.assertRaises(ValueError):self.check()
                self.stats[name]=old
    def test_interior_forged_header_is_not_allocation(self):
        struct.pack_into('<4I',self.data,16,0x314b4c42,16,1,0)
        self.assertEqual(self.check()['allocated_payload_starts'],[0x11003040])

if __name__=='__main__':unittest.main()
