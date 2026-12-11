"""Host-only controls over preserved actual capsule metadata; no admission run."""
import copy
from pathlib import Path
import sys
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'tools'))
import admit_si34_diagnostic_provenance_r2 as successor


class ActualResidentAliases(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.f, cls.d, cls.helper_pins = successor.frozen_helpers()
        cls.old_runtime = cls.d.read(successor.WORK/'builds/integrated-standard-r6/runtime/runtime.json')
        cls.output = successor.WORK/'builds/diagnostic-standard-after-log-ordinary-r2'
        cls.new_runtime = cls.d.read(cls.output/'runtime/runtime.json')
        cls.before = cls.d.read(cls.d.checked(cls.old_runtime['capsule']))
        cls.after = cls.d.read(cls.d.checked(cls.new_runtime['capsule']))
        cls.old_build = cls.d.read(cls.d.checked(cls.before['build_receipt']))
        cls.new_build = cls.d.read(cls.d.checked(cls.after['build_receipt']))

    def setUp(self):
        self.a = copy.deepcopy(self.before)
        self.b = copy.deepcopy(self.after)
        self.ob = copy.deepcopy(self.old_build)
        self.nb = copy.deepcopy(self.new_build)

    def evaluate(self):
        return successor.resident_aliases(self.a, self.b, self.ob, self.nb, self.d)

    def reject(self):
        with self.assertRaises(ValueError):
            self.evaluate()

    def test_actual_original_policy_failure_preserved(self):
        # This is the original capsule subcheck, not original create() replay.
        with self.assertRaisesRegex(ValueError, '^capsule content changed beyond four exact provenance roles$'):
            self.d.capsule_provenance(self.old_runtime, self.new_runtime, self.output)
        self.assertEqual(successor.file_pin(successor.FAILURE)['sha256'], successor.FAILURE_SHA)
        self.assertFalse((successor.FAILURE.parent/'REVISION.json').exists())

    def test_actual_capsule_and_bound_policy_successor(self):
        # Actual files/hash checks, without mock; no whole admission is run.
        result = successor.capsule_provenance_r2(self.old_runtime, self.new_runtime, self.output, self.d)
        self.assertEqual([x['BUILD_role'] for x in result['current_resident_aliases']], ['elf', 'profile_image'])
        self.assertTrue(result['historical_resolution_records_and_all_other_fields_unchanged'])
        self.assertFalse(result['general_path_replacement_allowed'])

    def reject_changed_json(self, role, change, message):
        # Explicit synthetic JSON-reader control: original on-disk artifacts and
        # all checked() hashes stay untouched. This is not an admission proof.
        path = Path(self.new_runtime[role]['path'])
        original_read = self.d.read
        modified = copy.deepcopy(original_read(path))
        change(modified)
        def read(value):
            return copy.deepcopy(modified) if Path(value) == path else original_read(value)
        with mock.patch.object(self.d, 'read', side_effect=read):
            with self.assertRaisesRegex(ValueError, message):
                successor.capsule_provenance_r2(self.old_runtime, self.new_runtime, self.output, self.d)

    def test_unknown_capsule_top_field_rejected(self):
        self.reject_changed_json('capsule', lambda value: value.update(unreviewed=True),
                                 'capsule changed beyond exact provenance roles')

    def test_bound_alias_must_equal_source_capsule(self):
        def change(value):
            value['input_resolution']['files'][0]['resolved_pin']['path'] = self.a['initial_elf']['path']
        self.reject_changed_json('bound_capsule', change, 'bound resolution differs from its source capsule')

    def test_unknown_bound_capsule_field_rejected(self):
        self.reject_changed_json('bound_capsule', lambda value: value.update(unreviewed=True),
                                 'bound capsule changed beyond exact provenance')

    def test_bound_gateway_must_keep_exact_new_role(self):
        def change(value):
            value['gateway_binding']['gateway_elf'] = copy.deepcopy(self.old_runtime['elf'])
        self.reject_changed_json('bound_capsule', change, 'bound capsule changed beyond exact provenance')

    def test_actual_aliases_preserve_input_objects(self):
        original = copy.deepcopy((self.a, self.b, self.ob, self.nb))
        expected, proof = self.evaluate()
        self.assertEqual(expected, self.b['input_resolution'])
        self.assertEqual(len(proof), 2)
        self.assertEqual((self.a, self.b, self.ob, self.nb), original)
        self.assertEqual(expected['files'][2:], self.a['input_resolution']['files'][2:])

    def test_wrong_original_alias_path(self):
        self.b['input_resolution']['files'][0]['original_pin']['path'] = self.a['initial_elf']['path']
        self.reject()

    def test_wrong_resolved_alias_path(self):
        self.b['input_resolution']['files'][1]['resolved_pin']['path'] = self.a['initial_profile_image']['path']
        self.reject()

    def test_alias_and_build_same_content_different_path_rejected(self):
        # Both original/resolved aliases name a real, same-byte old file, but
        # the exact new BUILD role is still the new output. Hash alone is not enough.
        for key in ('original_pin', 'resolved_pin'):
            self.b['input_resolution']['files'][0][key] = copy.deepcopy(self.a['initial_elf'])
        self.reject()

    def test_alias_and_build_must_match_capsule_top_role(self):
        self.b['initial_elf'] = copy.deepcopy(self.a['initial_elf'])
        self.reject()

    def test_record_order_rejected(self):
        self.b['input_resolution']['files'][:2] = self.b['input_resolution']['files'][1::-1]
        self.reject()

    def test_duplicate_role_rejected(self):
        self.b['input_resolution']['files'][1] = copy.deepcopy(self.b['input_resolution']['files'][0])
        self.reject()

    def test_missing_record_rejected(self):
        del self.b['input_resolution']['files'][1]
        self.reject()

    def test_extra_record_rejected(self):
        self.b['input_resolution']['files'].append(copy.deepcopy(self.b['input_resolution']['files'][0]))
        self.reject()

    def test_alias_hash_rejected(self):
        self.b['input_resolution']['files'][0]['original_pin']['sha256'] = '0'*64
        self.reject()

    def test_all_alias_hash_fields_cannot_claim_false_content(self):
        for pin in (self.nb['elf'], self.b['initial_elf'],
                    self.b['input_resolution']['files'][0]['original_pin'],
                    self.b['input_resolution']['files'][0]['resolved_pin']):
            pin['sha256'] = '0'*64
        self.reject()

    def test_all_alias_size_fields_cannot_claim_false_content(self):
        for pin in (self.nb['profile_image'], self.b['initial_profile_image'],
                    self.b['input_resolution']['files'][1]['original_pin'],
                    self.b['input_resolution']['files'][1]['resolved_pin']):
            pin['bytes'] += 1
        self.reject()

    def test_original_record_not_ignored(self):
        self.a['input_resolution']['files'][0]['resolved_pin']['sha256'] = 'f'*64
        self.reject()

    def test_relocation_flag_true_rejected(self):
        self.b['input_resolution']['files'][0]['explicitly_relocated'] = True
        self.reject()

    def test_relocation_flag_integer_zero_rejected(self):
        self.b['input_resolution']['files'][0]['explicitly_relocated'] = 0
        self.reject()

    def test_unknown_record_field_rejected(self):
        self.b['input_resolution']['files'][0]['unreviewed'] = True
        self.reject()

    def test_unknown_pin_field_rejected(self):
        self.b['input_resolution']['files'][0]['original_pin']['unreviewed'] = True
        self.reject()

    def test_unknown_resolution_field_rejected(self):
        self.b['input_resolution']['unreviewed'] = True
        self.reject()

    def test_resolution_schema_changed_rejected(self):
        self.b['input_resolution']['schema'] = 'other/1'
        self.reject()

    def test_historical_record_path_changed_rejected(self):
        self.b['input_resolution']['files'][2]['original_pin']['path'] += '-changed'
        self.reject()

    def test_historical_record_order_changed_rejected(self):
        rows = self.b['input_resolution']['files']
        rows[2], rows[3] = rows[3], rows[2]
        self.reject()

    def test_prefix_rule_changed_rejected(self):
        self.b['input_resolution']['prefixes'].append({'old': '/a', 'new': '/b'})
        self.reject()

    def test_original_receipt_rewrite_claim_rejected(self):
        self.b['input_resolution']['original_receipts_rewritten'] = True
        self.reject()

    def test_frozen_module_path_collision_rejected(self):
        fake = type('Fake', (), {'__file__': '/wrong/admit_si34_diagnostic_after_log.py'})()
        with mock.patch.dict(sys.modules, {'admit_si34_diagnostic_after_log': fake}):
            with self.assertRaisesRegex(ValueError, 'different already loaded frozen helper'):
                successor.frozen_helpers()

    def test_new_schema_not_original_lane_revision(self):
        self.assertNotEqual(successor.SCHEMA, self.d.SCHEMA)
        self.assertEqual(self.d.SCHEMA, 'si34-standard-after-log-diagnostic-revision/1')


if __name__ == '__main__':
    unittest.main()
