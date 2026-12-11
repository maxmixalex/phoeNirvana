import hashlib
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tools'))
import stock31_physical_abi as abi
import verify_cx64_physical_probe as probe


class CXPhysicalPlatform(unittest.TestCase):
    def setUp(self):
        self.directory=ROOT/'evidence/cx64-physical-platform-r1'
        self.result=json.loads((self.directory/'RESULT.json').read_text())
        self.descriptor=json.loads((self.directory/'cx.json').read_text())

    def test_actual_metadata_and_honest_write_scope(self):
        r=self.result;self.assertTrue(r['passed'] and r['successful_original_capacity_disk_info_geometry'])
        self.assertEqual(r['actual_RAM_stack_report']['words'][3:10],[0,120930304,0,2048,1,59008,59008])
        self.assertEqual(r['actual_RAM_stack_report']['address'],0x13ece21c)
        self.assertEqual(hashlib.sha256((self.directory/'cx-readonly.tns').read_bytes()).hexdigest(),probe.PROBE)
        self.assertEqual([x['NAND_audit']['commits']for x in r['stages']],[21,0,83,0])
        self.assertTrue(r['launch_NAND_mutations_present'])
        self.assertFalse(r['launch_mutation_cause_attributed'])
        self.assertTrue(r['normal_Documents_launch_and_return'])
        for key in ('native_create_destroy_mount_flush_qualified','selected_physical_component_executed',
                    'resident_lifecycle_qualified','OS64_runtime_qualified','physical_execution'):
            self.assertFalse(r[key])

    def test_real_report_rejects_every_changed_field_and_duplicates(self):
        ram=bytearray(64<<20);words=self.result['actual_RAM_stack_report']['words'];objects=self.result['actual_original_objects']
        struct.pack_into('<16I',ram,0x1000,*words)
        self.assertEqual(probe.report_from_ram(ram,objects,self.descriptor)['address'],0x10001000)
        for i in range(16):
            changed=list(words);changed[i]^=1;struct.pack_into('<16I',ram,0x1000,*changed)
            with self.subTest(field=i):
                with self.assertRaises(ValueError):probe.report_from_ram(ram,objects,self.descriptor)
        struct.pack_into('<16I',ram,0x1000,*words);struct.pack_into('<16I',ram,0x2000,*words)
        with self.assertRaises(ValueError):probe.report_from_ram(ram,objects,self.descriptor)

    def test_CM_complete_resident_unchanged_and_CX_independent(self):
        r=json.loads((self.directory/'default-CM-CM-IDENTICAL.json').read_text())
        self.assertTrue(r['default_CM_complete_ELF_byte_identical'])
        self.assertEqual(hashlib.sha256((self.directory/'default-CM-resident31.elf').read_bytes()).hexdigest(),r['elf_sha256'])
        cm=json.loads((self.directory/'cm-cas.json').read_text())
        self.assertEqual(len(abi.FUNCTIONS),21);self.assertEqual(len(abi.GLOBALS),12)
        for key in abi.FUNCTIONS:self.assertNotEqual(cm['entries'][key]['address'],self.descriptor['entries'][key]['address'])
        for key in abi.GLOBALS:
            self.assertEqual(self.descriptor['entries'][key]['literal_load']['value'],self.descriptor['entries'][key]['address'])
        self.assertEqual(self.descriptor['entries']['FIM_CALLBACK']['address'],0x10a59754)
        self.assertEqual((self.directory/'cx-physical-selected.h').read_text(),abi.generate(self.descriptor))
        with self.assertRaises(ValueError):abi.generate(cm)


if __name__=='__main__':unittest.main()
