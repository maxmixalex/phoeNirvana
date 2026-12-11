"""Host transport checks only; do not stand in for native file execution."""
import hashlib
from pathlib import Path
import struct
import sys
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
from si34_inner_inventory_capture import decode,MAGIC,SECTOR,ARENA_BYTES

def capture():
    blocks=[bytes(SECTOR),b'\xff'*SECTOR,bytes(range(256))*8]
    data=bytearray(128)
    for i,b in enumerate(blocks):
        kind=0 if not any(b)else 1 if b==b'\xff'*SECTOR else 2
        data.extend(struct.pack('<II',i,kind))
        if kind==2:data.extend(b)
    original=b''.join(blocks)
    struct.pack_into('<8I',data,0,MAGIC,2,2,len(original),len(original),3,0,len(data))
    data[32:64]=hashlib.sha256(original).digest()
    struct.pack_into('<10I',data,64,3,len(original),0,0,0,1,1,2,0,ARENA_BYTES)
    return data,original

class Capture(unittest.TestCase):
    def test_complete_fill_and_content_bytes(self):
        data,original=capture();self.assertEqual(decode(data,expected_bytes=len(original)),original)
        self.assertEqual(decode(data+bytes(128),expected_bytes=len(original)),original)
    def test_incomplete_short_wrong_size_and_error(self):
        data,original=capture()
        for index,value in [(0,0),(1,1),(2,1),(3,SECTOR),(4,SECTOR),(5,2),(6,1),(7,len(data)+1)]:
            with self.subTest(index=index):
                bad=bytearray(data);struct.pack_into('<I',bad,index*4,value)
                with self.assertRaises(ValueError):decode(bad,expected_bytes=len(original))
        with self.assertRaises(ValueError):decode(data[:-1],expected_bytes=len(original))
    def test_duplicate_unknown_extra_and_nonzero_trailer(self):
        data,original=capture()
        for offset,value in [(136,0),(132,7)]:
            bad=bytearray(data);struct.pack_into('<I',bad,offset,value)
            with self.assertRaises(ValueError):decode(bad,expected_bytes=len(original))
        with self.assertRaises(ValueError):decode(data+b'x',expected_bytes=len(original))
        bad=bytearray(data)+struct.pack('<II',3,0);struct.pack_into('<I',bad,28,len(bad))
        with self.assertRaises(ValueError):decode(bad,expected_bytes=len(original))
    def test_native_receipts_are_required(self):
        data,original=capture()
        for offset in range(64,128,4):
            with self.subTest(offset=offset):
                bad=bytearray(data);bad[offset+3 if offset==64 else offset]^=0x80
                with self.assertRaises(ValueError):decode(bad,expected_bytes=len(original))

    def test_content_hash_and_bound(self):
        data,original=capture();data[-1]^=1
        with self.assertRaises(ValueError):decode(data,expected_bytes=len(original))
        with self.assertRaises(ValueError):decode(data,expected_bytes=len(original),maximum_bytes=64)

if __name__=='__main__':unittest.main()
