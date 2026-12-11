"""Host seam controls; no full admission, model, volume or upload is run."""
import copy
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'tools'))
import si34_diagnostic_provenance_lane_sources as sources
import si34_diagnostic_ordinary_provenance_r2 as lane
import admit_si34_diagnostic_after_log as old_admission


class AdmissionSeam(unittest.TestCase):
    def test_exact_actual_revision_and_monitor_identity(self):
        value = sources.revision_identity(sources.REVISION)
        self.assertEqual(value['sha256'], sources.REVISION_SHA)
        self.assertEqual(Path(sources.admission.__file__), sources.READER)
        self.assertEqual(sources.pin(sources.READER)['sha256'], sources.READER_SHA)

    def test_actual_new_revision_still_rejected_by_old_2cd(self):
        with self.assertRaisesRegex(ValueError, '^diagnostic revision schema/reader differs$'):
            old_admission.verify(sources.REVISION)

    def test_copied_same_bytes_revision_is_not_the_actual_role(self):
        with tempfile.TemporaryDirectory() as td:
            copy_path = Path(td)/'REVISION.json'
            copy_path.write_bytes(sources.REVISION.read_bytes())
            with self.assertRaisesRegex(ValueError, 'only exact actual successor revision role'):
                sources.revision_identity(copy_path)

    def test_new_lane_explicitly_calls_frozen_verify(self):
        # This mocked return only verifies control flow. The actual complete
        # admission is the immutable 3ddf receipt, not this unit-test fixture.
        value = sources.read(sources.REVISION)
        with patch.object(sources.admission, 'verify', return_value=value) as verify:
            self.assertEqual(lane.diagnostic(sources.REVISION), value)
            verify.assert_called_once_with(sources.REVISION)

    def test_changed_monitor_during_full_verifier_is_not_accepted(self):
        value = sources.read(sources.REVISION)
        identity = sources.pin(sources.REVISION)
        with patch.object(sources.admission, 'verify', return_value=value), \
             patch.object(lane, 'revision_identity', side_effect=[identity, ValueError('monitor changed after verifier')]):
            with self.assertRaisesRegex(ValueError, 'monitor changed after verifier'):
                lane.diagnostic(sources.REVISION)

    def test_both_actual_postbuild_roles_are_recorded(self):
        actual = sources.postbuild_receipts()
        self.assertEqual(set(actual), {'revision', 'monitor'})
        self.assertEqual(actual['revision'], sources.pin(sources.REVISION))
        self.assertEqual(actual['monitor'], sources.pin(sources.MONITOR))

    def test_monitor_changed_while_reading_success_semantics_rejected(self):
        original_pin = sources.pin; count = 0
        def changing(path):
            nonlocal count
            value = original_pin(path)
            if Path(path) == sources.MONITOR:
                count += 1
                if count > 1:
                    return dict(value, sha256='0'*64)
            return value
        with patch.object(sources, 'pin', side_effect=changing):
            with self.assertRaisesRegex(ValueError, 'actual admission receipts changed during identity check'):
                sources.revision_identity(sources.REVISION)

    def test_source_verification_failure_is_propagated(self):
        with patch.object(sources.admission, 'verify', side_effect=ValueError('full verifier rejected')):
            with self.assertRaisesRegex(ValueError, 'full verifier rejected'):
                lane.diagnostic(sources.REVISION)

    def test_old_schema_or_scope_cannot_pass_after_verifier_call(self):
        value = sources.read(sources.REVISION)
        for field, bad in [('schema', 'si34-standard-after-log-diagnostic-revision/1'),
                           ('diagnostic_only', False), ('ordinary_execution_admission', True),
                           ('actual_native_NULL_observed', True), ('production_acceptance_inherited', True),
                           ('original2cd_ordinary_lane_accepts_this_successor_schema', True)]:
            changed = copy.deepcopy(value); changed[field] = bad
            with self.subTest(field=field), patch.object(sources.admission, 'verify', return_value=changed):
                with self.assertRaisesRegex(ValueError, 'explicit separately audited diagnostic revision required'):
                    lane.diagnostic(sources.REVISION)

    def test_old_review_and_plan_schemas_remain_distinct(self):
        self.assertNotEqual(lane.PLAN, 'si34-standard-diagnostic-ordinary-plan/1')
        self.assertNotEqual(lane.RESULT, 'si34-standard-diagnostic-ordinary-result/1')
        self.assertNotEqual(lane.REVIEW, 'si34-standard-diagnostic-ordinary-review/1')
        with tempfile.TemporaryDirectory() as td:
            path = Path(td)/'old-plan.json'
            path.write_text(json.dumps(dict(schema='si34-standard-diagnostic-ordinary-plan/1', diagnostic_only=True)))
            with self.assertRaisesRegex(ValueError, 'separate diagnostic plan schema required'):
                lane.validate_plan(path)

    def test_foreign_already_loaded_successor_rejected(self):
        fake = type('Wrong', (), {'__file__': '/wrong/admit_si34_diagnostic_provenance_r2.py'})()
        with patch.dict(sys.modules, {'admit_si34_diagnostic_provenance_r2': fake}):
            with self.assertRaisesRegex(ValueError, 'different already loaded successor reader'):
                sources.load_successor()

    def test_original_full_source_set_and_identity_are_not_replaced_by_one_hash(self):
        actual = sources.read(sources.REQUEST)['source']
        changes = [lambda value: value.update(root='/wrong-frozen-tree'),
                   lambda value: value.update(commit='0'*40),
                   lambda value: value['files'].pop(),
                   lambda value: value['files'].reverse(),
                   lambda value: value['files'].append(dict(path='/unexpected', bytes=1, sha256='0'*64))]
        for change in changes:
            altered = copy.deepcopy(actual); change(altered)
            with self.subTest(change=change), patch.object(sources, 'clean_tree', return_value={}), \
                 patch.object(sources.build_plan, 'source_tree', return_value=altered):
                with self.assertRaisesRegex(ValueError, 'complete original request/source identity differs'):
                    sources.source_tree()

    def test_new_tools_must_be_complete_tracked_roles(self):
        # Deliberately fake only git metadata; immutable original files/pins
        # remain real. This is a missing new-tool closure negative control.
        actual = sources.read(sources.REQUEST)['source']
        with patch.object(sources, 'clean_tree', return_value={}), \
             patch.object(sources.build_plan, 'source_tree', return_value=actual), \
             patch.object(sources.subprocess, 'check_output', return_value=b''):
            with self.assertRaisesRegex(ValueError, 'all new tools must be tracked'):
                sources.source_tree()

    def test_frozen_commit_mismatch_rejected(self):
        with patch.object(sources.subprocess, 'check_output', return_value='0'*40+'\n'):
            with self.assertRaisesRegex(ValueError, 'frozen source commit changed'):
                sources.clean_tree(sources.SUCCESSOR, '0dad57abf9e2036edbb0c4dfd1c21ec3036a27ce')

    def test_changed_success_monitor_not_ignored(self):
        original_pin = sources.pin
        def changed(path):
            value = original_pin(path)
            return dict(value, sha256='0'*64) if Path(path) == sources.MONITOR else value
        with patch.object(sources, 'pin', side_effect=changed):
            with self.assertRaisesRegex(ValueError, 'actual successful successor admission changed'):
                sources.revision_identity(sources.REVISION)

    def test_actual_known_launcher_and_CP15_bytes(self):
        revision = sources.read(sources.REVISION)
        build = sources.read(sources.checked(revision['new_BUILD']))
        parent = sources.read(sources.WORK/'runs/integrated-standard-r6/stock-select2-r2/segment/RESULT.json')
        plan = sources.read(sources.checked(parent['plan']))
        proof = lane.byte_contract(build, dict(model_build=plan['inputs']['model_build']))
        self.assertEqual(proof['launcher_raw_PC'], 0x114bd910)
        self.assertEqual(proof['launcher_instruction_offset'], 0x124)
        self.assertFalse(proof['changed_relocation_accepted'])
        self.assertFalse(proof['guest_CP15_semantics_changed'])


if __name__ == '__main__':
    unittest.main()
