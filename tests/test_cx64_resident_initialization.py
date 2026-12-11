import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tools'))
from stock31_resident_abi import recover_resident,generate,REPLACEMENTS


class CXResidentInitialization(unittest.TestCase):
    def test_actual_selected_ELF_and_exact_original_diff(self):
        d=ROOT/'evidence/cx64-resident-initialization-r1';r=json.loads((d/'RESULT.json').read_text());b=json.loads((d/'BUILD.json').read_text())
        self.assertTrue(r['passed'] and r['default_CM_complete_ELF_byte_identical'])
        self.assertTrue(r['exact_profile_diff_only_16_recorded_entries'])
        self.assertEqual(len(r['original_replacements']),16)
        self.assertEqual(r['CM_service_literal_scan_matches'],[])
        self.assertEqual(hashlib.sha256((d/'resident31.elf').read_bytes()).hexdigest(),r['CX_ELF']['sha256'])
        self.assertEqual((d/'default-CM-resident31.elf').read_bytes(),(ROOT/'evidence/cx64-physical-platform-r1/default-CM-resident31.elf').read_bytes())
        self.assertEqual((d/'original-platform-selected.h').read_text(),generate(b['platform_abi']))
        self.assertEqual(b['platform_abi']['initialization']['REL_INIT']['address'],b['platform_abi']['REL']['table']['entries'][0])
        for key in ('resident_initialization_executed','complete_runtime_dependency_closure','original_Launcher_handoff_qualified','OS64_runtime_qualified','physical_execution'):
            self.assertFalse(r[key])

    def test_allocator_aliases_are_bound_as_complete_sets(self):
        self.assertEqual(REPLACEMENTS['pnr_allocate'],((0x103807f4,0x103b67f0),(0x10396d0c,0x103ccd08)))
        b=json.loads((ROOT/'evidence/cx64-resident-initialization-r1/BUILD.json').read_text())
        r=b['platform_abi']['replacements']['pnr_allocate']
        self.assertTrue(r['entire_matching_entry_set_verified'])
        self.assertEqual(r['cx_entries'],[0x10396d0c,0x103ccd08])
        self.assertEqual(len(r['original_CX_entries']),2)

    def test_foreign_images_and_target_cannot_select_CX(self):
        with tempfile.TemporaryDirectory()as t:
            p=Path(t)/'wrong.bin';p.write_bytes(b'wrong image')
            with self.assertRaisesRegex(ValueError,'wrong exact original'):recover_resident(p,p)
        with self.assertRaises(ValueError):generate({'target':'cm-cas'})


if __name__=='__main__':unittest.main()
