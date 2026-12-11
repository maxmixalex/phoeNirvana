import importlib.util
import json
from pathlib import Path
import struct
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('sample_copy_contract', ROOT/'tools/prepare_si34_sample_copy_contract.py')
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
W = ROOT.parent
RAW = W/'recovery/inputs/history-entry/history/inputs/CM24.raw'
PROFILE = W/'recovery/sample-optional-r1/profile-final/PROFILE.json'
HOME = W/'recovery/standard-r6-actual-Home-r1/FILE-OBJECTS.json'
INVENTORY = W/'recovery/standard-r6-inner-capacity-r1/REPORT.json'

class PureControls(unittest.TestCase):
    def test_ARM_decode_signed_target_and_nonbranch_rejection(self):
        self.assertEqual(m.branch(struct.pack('<I', 0x0afffffe), m.BASE), (0, False, m.BASE))
        with self.assertRaisesRegex(ValueError, 'not ARM'):
            m.branch(struct.pack('<I', 0xe1a00000), m.BASE)

    def test_wrong_original_code_rejected(self):
        with self.assertRaisesRegex(ValueError, 'exact CM24'):
            m.code_proof(b'not original')

    def test_preparation_never_claims_whole_parser_or_GUI_execution(self):
        fixture = m.leaf_fixture()
        self.assertFalse(fixture['executable'])
        self.assertFalse(fixture['full_copy_loop_entry_executed'])
        self.assertFalse(fixture['original_sample_copy_or_GUI_pass'])
        calls = {row['role']: row for row in fixture['native_calls']}
        self.assertEqual(calls['line_2']['expected'], 0)
        self.assertEqual(calls['final_EOF']['expected'], 16)
        self.assertEqual(calls['final_error']['expected'], 0)
        self.assertEqual(calls['close']['expected'], 0)
        self.assertEqual(fixture['mode'], 'r')

@unittest.skipUnless(all(path.is_file() for path in (RAW, PROFILE, HOME, INVENTORY)), 'exact private inputs required')
class OriginalInputControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw = RAW.read_bytes()

    def test_actual_branch_error_and_marker_failure_paths(self):
        proof = m.code_proof(self.raw)
        self.assertEqual(len(proof['branches']), 20)
        self.assertEqual(m.branch(self.raw, 0x1002de04), (0, False, 0x1002de68))
        self.assertEqual(m.branch(self.raw, 0x1002e3bc), (0, False, 0x1002e3c4))
        self.assertEqual(struct.unpack_from('<I', self.raw, 0x1002e3d0-m.BASE)[0], 0xe5863000)
        self.assertEqual(m.branch(self.raw, 0x10a3f108), (0, False, 0x10a3f130))

    def test_actual_Home_and_native_inventory_boundary_is_retained_sample_profile(self):
        result = m.build(RAW, PROFILE, HOME, INVENTORY)
        actual = result['actual_retained_Standard']
        self.assertTrue(actual['samples_retained'])
        self.assertFalse(actual['experimental_profile_used'])
        self.assertEqual(actual['marker']['bytes'], 0)
        self.assertEqual(actual['sample_document_bytes'], 434805)
        self.assertEqual(len(actual['matching_original_samples']), 2)
        self.assertFalse(result['scope']['experimental_GUI_passed'])
        self.assertFalse(result['scope']['original_ARM_executed'])

    def test_modified_metadata_not_reused_as_actual_evidence(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)/'HOME.json'
            home = json.loads(HOME.read_text()); home['first_start_flag']['value'] = 1
            path.write_text(json.dumps(home))
            with self.assertRaisesRegex(ValueError, 'original input identity'):
                m.build(RAW, PROFILE, path, INVENTORY)

if __name__ == '__main__':
    unittest.main()
