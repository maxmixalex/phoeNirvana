import hashlib
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tools'))
import verify_cx64_ordinary_sdk as sdk
import stock31_abi as rel


class CXOrdinarySDK(unittest.TestCase):
    def test_actual_normal_launch_read_close_and_return(self):
        directory=ROOT/'evidence/cx64-ordinary-sdk-r1'
        report=json.loads((directory/'RESULT.json').read_text())
        self.assertTrue(report['passed'])
        self.assertEqual([x['stage'] for x in report['stages']],list(sdk.STAGES))
        self.assertEqual(report['actual_RAM_stack_report']['words'],[1,3,1431,0x32934669,7,1,0,0,0])
        self.assertTrue(report['source_rebuilt_matches_actual_USB_GET'])
        self.assertEqual(hashlib.sha256((directory/'cx-readonly.tns').read_bytes()).hexdigest(),sdk.PROBE)
        for stage in report['stages']:
            actual=json.loads((directory/stage['stage']/'RESULT.json').read_text())
            self.assertTrue(actual['accepted'])
            self.assertEqual(actual['summary']['model'],'cx')
            self.assertEqual(actual['summary']['ram_mib'],64)
            self.assertEqual(actual['NAND_audit']['intents'],0)
            self.assertEqual(actual['NAND_audit']['commits'],0)
            self.assertEqual(actual['summary']['unsupported_accesses'],0)
            self.assertEqual(actual['summary']['machine_resets'],0)
        for key in ('successful_seek_qualified','whole_SDK_qualified','OS64_runtime_qualified',
                    'physical_execution','new_installation','CPU_RAM_or_device_injection'):
            self.assertFalse(report[key])

    def test_ram_report_requires_complete_content_and_unique_record(self):
        probe=(ROOT/'evidence/cx64-ordinary-sdk-r1/cx-readonly.tns').read_bytes()
        ram=bytearray(64<<20);words=[1,3,1431,0x32934669,7,1,0,0,0]
        struct.pack_into('<9I',ram,0x1000,*words)
        self.assertEqual(sdk.report_from_ram(ram,probe)['address'],0x10001000)
        for index in (2,3,4,5,6,7,8):
            with self.subTest(field=index):
                changed=list(words);changed[index]^=1;struct.pack_into('<9I',ram,0x1000,*changed)
                with self.assertRaises(ValueError):sdk.report_from_ram(ram,probe)
        struct.pack_into('<9I',ram,0x1000,*words);struct.pack_into('<9I',ram,0x2000,*words)
        with self.assertRaises(ValueError):sdk.report_from_ram(ram,probe)

    def test_fnv_is_byte_exact(self):
        self.assertEqual(sdk.fnv(b'hello'),0x4f9f2cab)
        self.assertNotEqual(sdk.fnv(b'hello'),sdk.fnv(b'Hello'))

    def test_independent_REL_descriptors_and_native_error(self):
        directory=ROOT/'evidence/stock31-abi-r1'
        builds=[json.loads((directory/target/'BUILD.json').read_text()) for target in ('cm-cas','cx')]
        self.assertEqual([b['descriptor']['RAM_bytes']for b in builds],[32<<20,64<<20])
        self.assertNotEqual(builds[0]['descriptor']['table']['entries'],builds[1]['descriptor']['table']['entries'])
        for build in builds:
            descriptor=build['descriptor'];self.assertEqual(len(descriptor['original_constructor_loads']),27)
            self.assertEqual(len(build['shared_adapters']),2)
        result=json.loads((directory/'RESULT.json').read_text())
        self.assertTrue(result['passed'] and result['original_RAM_unchanged'] and result['original_VFS_unchanged'])
        self.assertEqual([result['report'][n+'_result']for n in ('read','seek','close')],[-3020]*3)
        self.assertFalse(result['successful_file_read_or_reopen_qualified'])
        for target in ('cm','cx-cas'):
            with self.assertRaisesRegex(ValueError,'not recovered'):rel.extract('/never-read',target)


if __name__=='__main__':unittest.main()
