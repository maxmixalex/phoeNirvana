import importlib.util
from pathlib import Path
import struct
import sys
import unittest
import zlib

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tools'))
spec=importlib.util.spec_from_file_location('nest_observer',ROOT/'tools/observe_si34_nest_endpoint_v3.py')
observer=importlib.util.module_from_spec(spec);spec.loader.exec_module(observer)

class NestEndpointObserver(unittest.TestCase):
    def test_retained_record_validates_generation_and_both_crcs(self):
        for version in (1,2):
            inner=bytearray(struct.pack('<8I',0x524e4e50,version,544,0x700,0x102dc6b0,1,0,0))
            for path in (b'A:\\documents\\phoenirvana\\nest\\',b'A:\\documents\\'):
                inner+=path+bytes(256-len(path))
            crc=zlib.crc32(inner);struct.pack_into('<2I',inner,24,crc,0x524e4e50^crc)
            data=bytearray(struct.pack('<8I',0x434e4e50,1,576,83,crc,0,0,0))+inner
            outer=zlib.crc32(data);struct.pack_into('<2I',data,24,outer,0x434e4e50^outer)
            self.assertTrue(observer.retained_receipt(bytes(data),83,version)['valid'])
            self.assertFalse(observer.retained_receipt(bytes(data),83,3-version)['valid'])
            self.assertFalse(observer.retained_receipt(bytes(data),84,version)['valid'])
            data[64]^=1;self.assertFalse(observer.retained_receipt(bytes(data),83,version)['valid'])
        self.assertTrue(observer.retained_receipt(bytes(576),83)['all_zero'])

    def test_exact_receipt_fields_and_signed_statuses(self):
        words=[0]*20;words[1]=1;words[13]=(-6102)&0xffffffff;words[17]=4
        row=observer.fields(struct.pack('<20I',*words),observer.REPORT_FIELDS,('result','setup_result'))
        self.assertEqual((row['direction'],row['result'],row['setup_result']),(1,-6102,4))
        with self.assertRaises(ValueError):observer.fields(bytes(76),observer.REPORT_FIELDS)
        extended=observer.REPORT_ABI['b9bf60a3c21d2d651a8ed3e2d9ffb0ebf31a2a3a139aed63a7061a6af999dc90']
        row=observer.fields(struct.pack('<22I',*(words+[3,1])),extended,('result','setup_result'))
        self.assertEqual((row['moved'],row['recovery_pending']),(3,1))

    def test_browser_suffix_never_changes_the_retained_page_banks(self):
        import copy
        from si34_nest_layout import page_banks,page_addresses,PRIMARY_START,OVERFLOW_END
        banks=page_banks(PRIMARY_START,388)
        runtime=dict(native_modules=[],resident_reservation_kib=1852,reserved_end=OVERFLOW_END,
            physical_pages=[dict(pa=a)for a in page_addresses(banks)],capsule_page_banks=banks)
        self.assertIsNone(observer.runtime_layout(runtime))
        row=dict(id='native-bounded-browser-cm24-v1')
        newer=copy.deepcopy(runtime);newer.update(native_modules=[row],resident_reservation_kib=1868,
                                                 reserved_end=OVERFLOW_END+16384)
        self.assertEqual(observer.runtime_layout(newer),row)
        for key,value in [('native_modules',[]),('native_modules',[row,row]),
                          ('resident_reservation_kib',1852),('reserved_end',OVERFLOW_END+20480)]:
            bad=copy.deepcopy(newer);bad[key]=value
            with self.subTest(key=key,value=value),self.assertRaises(ValueError):observer.runtime_layout(bad)
        bad=copy.deepcopy(newer);bad['physical_pages'][-1]['pa']+=4096
        with self.assertRaises(ValueError):observer.runtime_layout(bad)
        bad=copy.deepcopy(newer);bad['capsule_page_banks'][-1]['physical_end']+=4096
        with self.assertRaises(ValueError):observer.runtime_layout(bad)

    def test_canonical_roots_and_partial_setup_strings(self):
        self.assertTrue(observer.legal_root('A:\\documents\\phoeNirvana\\nest\\',True))
        for path in ('A:\\documents\\..\\nest\\','B:\\documents\\nest\\','A:\\documents\\Nest\\','A:\\documents\\nest'):
            self.assertFalse(observer.legal_root(path,True))
        value=b'/phoeNirvana\0stale suffix';value+=bytes(256-len(value))
        self.assertEqual(observer.fixed_string(value,False),'/phoeNirvana')
        with self.assertRaises(ValueError):observer.fixed_string(value)
        with self.assertRaises(ValueError):observer.fixed_string(b'x'*256)

    def test_bounded_split_page_reads_and_duplicate_refusal(self):
        data=bytearray(observer.RAM_BYTES);data[4094:4096]=b'ab';data[8192:8194]=b'cd'
        rows=[dict(va=0x11000000,pa=observer.BASE,bytes=4096,mapped=True),
              dict(va=0x11001000,pa=observer.BASE+8192,bytes=4096,mapped=True)]
        memory=observer.Memory(data,rows)
        self.assertEqual(memory.resident(0x11000ffe,4),b'abcd')
        with self.assertRaises(ValueError):memory.resident(0x11002000,1)
        with self.assertRaises(ValueError):memory.read(observer.BASE-1,1)
        with self.assertRaises(ValueError):observer.Memory(data,rows+rows[:1])

if __name__=='__main__':unittest.main()
