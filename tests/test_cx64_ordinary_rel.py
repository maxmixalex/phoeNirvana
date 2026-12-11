import hashlib
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tools'))
import verify_cx64_ordinary_rel as rel


class CXOrdinaryREL(unittest.TestCase):
    def setUp(self):
        self.directory=ROOT/'evidence/cx64-ordinary-rel-r1'
        self.probe=(self.directory/'cx-readonly.tns').read_bytes()
        self.words=[0x43585246,1,2,0,2015,2015,0x884d659e,8,1,31,0,0,1,0,0,1]

    def test_actual_original_REL_and_normal_return(self):
        result=json.loads((self.directory/'RESULT.json').read_text())
        self.assertTrue(result['passed'])
        self.assertEqual(result['actual_RAM_stack_report']['words'],self.words)
        self.assertEqual(hashlib.sha256(self.probe).hexdigest(),rel.PROBE)
        self.assertEqual(result['actual_RAM_stack_report']['address'],0x13ece108)
        self.assertEqual([x['stage'] for x in result['stages']],list(rel.STAGES))
        for stage in result['stages']:
            actual=json.loads((self.directory/stage['stage']/'RESULT.json').read_text())
            self.assertTrue(actual['accepted'] and actual['clean'])
            self.assertEqual(actual['summary']['ram_mib'],64)
            if stage['stage']!='upload':self.assertEqual(stage['NAND_audit']['commits'],0)
        self.assertTrue(result['normal_Documents_launch_and_return'])
        self.assertTrue(result['successful_native_open_read_EOF_seek_close_reopen'])
        for key in ('OS64_runtime_qualified','resident_physical_closure_qualified',
                    'native_mount_unmount_flush_qualified','physical_execution','CPU_RAM_or_device_injection'):
            self.assertFalse(result[key])

    def test_incomplete_read_seek_or_close_cannot_pass(self):
        ram=bytearray(64<<20);struct.pack_into('<16I',ram,0x1000,*self.words)
        self.assertEqual(rel.report_from_ram(ram,self.probe)['address'],0x10001000)
        for index in range(16):
            changed=list(self.words);changed[index]=10 if index in (3,11) else changed[index]^1
            struct.pack_into('<16I',ram,0x1000,*changed)
            with self.subTest(field=index):
                with self.assertRaises(ValueError):rel.report_from_ram(ram,self.probe)

    def test_duplicate_and_wrong_probe_rejected(self):
        ram=bytearray(64<<20);struct.pack_into('<16I',ram,0x1000,*self.words)
        with self.assertRaises(ValueError):rel.report_from_ram(ram,self.probe[:-1]+b'X')
        struct.pack_into('<16I',ram,0x2000,*self.words)
        with self.assertRaises(ValueError):rel.report_from_ram(ram,self.probe)


if __name__=='__main__':unittest.main()
