"""Host-only reader controls using explicit synthetic PN0306 byte records."""
import gzip
from pathlib import Path
import struct
import sys
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tools'))
import review_si34_cm_power_functional as reader

SIZES=dict(zip(reader.MISC,[12,48,102,4096,12,8,24,72,1,20,120]))

def cpu_bytes(flags=(0,1,1,0),low=0xd3):
    b=bytearray(204);struct.pack_into('<I',b,60,0x10001234)
    struct.pack_into('<I',b,64,low);b[68:72]=bytes(flags);return bytes(b)

def synthetic_snapshot(path,remaining):
    h=bytearray(1032);struct.pack_into('<II',h,0,0xcafebee0,0x504e0306)
    n=bytearray(4232);struct.pack_into('<BBHB3xI',n,0,0xec,0xa1,2112,6,65536)
    with gzip.open(path,'wb')as f:
        f.write(h);f.write(struct.pack('<8I',0x44494e50,1,32,2,0x10000101,2,0x8c001cc4,0))
        f.write(n);f.write(struct.pack('<4I',0x31434e50,1,remaining,0))
        f.write(cpu_bytes());f.write(bytes(4));f.write(struct.pack('<I',32<<20))
        # Streaming zeros exercise the exact full memory record without a
        # full RAM/NAND temporary file or a claim of an actual model state.
        for _ in range(65):f.write(bytes(1<<20))
        for name in reader.MISC:f.write(bytes(SIZES[name]))
        f.write(struct.pack('<4I',0x414d4443,1,64,0));f.write(struct.pack('<16I',1,*([0]*15)))
        f.write(struct.pack('<4I',0x504c5343,1,32,0));f.write(struct.pack('<8I',1,*([0]*7)))

class PowerReaderTests(unittest.TestCase):
    def test_full_cpsr_all_flag_combinations_and_low28(self):
        for bits in range(16):
            flags=tuple((bits>>shift)&1 for shift in (3,2,1,0))
            self.assertEqual(reader.cpu_status(cpu_bytes(flags)),(0xd3,(bits<<28)|0xd3))

    def test_flags_and_low28_must_be_valid(self):
        for bad in (cpu_bytes((0,2,0,0)),cpu_bytes((0,0,255,0)),cpu_bytes(low=0xf00000d3),bytes(203)):
            with self.assertRaises(AssertionError):reader.cpu_status(bad)

    def test_metadata_requires_full_cpsr_and_exact_pc(self):
        observed=dict(PC=0x10001234,CPSR=0x600000d3,CPSR_low28=0xd3)
        reader.cpu_matches_metadata(observed,dict(pc=0x10001234,cpsr=0x600000d3))
        for meta in (dict(pc=0x10001234,cpsr=0xd3),dict(pc=0x10001238,cpsr=0x600000d3),
                     dict(pc=float(0x10001234),cpsr=0x600000d3),dict(pc=True,cpsr=0x600000d3)):
            with self.assertRaises(AssertionError):reader.cpu_matches_metadata(observed,meta)

    def test_observe_emits_full_and_low28_at_model_remaining_bounds(self):
        with tempfile.TemporaryDirectory(prefix='power-reader-')as tmp:
            for remaining in (0,3,4,5):
                path=Path(tmp)/f'{remaining}.snp';synthetic_snapshot(path,remaining)
                value=reader.observe(path,SIZES)
                self.assertEqual(value['CPSR'],0x600000d3)
                self.assertEqual(value['CPSR_low28'],0xd3)

    def test_observe_rejects_remaining_above_actual_model_bound(self):
        with tempfile.TemporaryDirectory(prefix='power-reader-')as tmp:
            for remaining in (6,0xffffffff):
                path=Path(tmp)/f'{remaining}.snp';synthetic_snapshot(path,remaining)
                with self.assertRaises(AssertionError):reader.observe(path,SIZES)

if __name__=='__main__':unittest.main()
