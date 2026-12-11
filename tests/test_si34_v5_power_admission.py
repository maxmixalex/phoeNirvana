"""Exact candidate selection controls; no firmware, ARM or native FS execution."""
import copy
import hashlib
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'host'))
from phoeplatform import PlatformError, catalog, diagnose, example_request, require_offline_build
from phoeplatform.storage import (CM_POWER_EVIDENCE, CM_POWER_IRQ_TUPLE, CM_POWER_TUPLES,
    CM_POWER_WAKE_TUPLE, PYTHON_SAMPLES_OFF8192, STANDARD8192, config_identity, pin, runtime_binding)


class ExactRuntimeStorageAdmission(unittest.TestCase):
    """Synthetic files isolate the source/module/storage gate from native validators."""
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.modules = {}
        for tuple_id, generation in CM_POWER_EVIDENCE.items():
            path = self.root/f'evidence/si34-cm-power-functional/{generation}/MODULE.json'
            path.parent.mkdir(parents=True)
            path.write_text(json.dumps({'synthetic_contract_fixture': tuple_id})+'\n')
            self.modules[tuple_id] = pin(path)
        self.root_patch = patch('phoeplatform.storage.ROOT', self.root)
        self.root_patch.start()
        self.addCleanup(self.root_patch.stop)

    def inputs(self, tuple_id):
        storage = PYTHON_SAMPLES_OFF8192 if tuple_id == CM_POWER_WAKE_TUPLE else STANDARD8192
        module = self.modules[tuple_id]
        platform = dict(qualified_tuple_id=tuple_id, requested={'storage': copy.deepcopy(storage)},
                        evidence_files=[module])
        runtime = dict(native_modules=[dict(id='native-cm-power-adapter-v1', manifest=module)],
                       storage_binding=module)
        return platform, runtime

    def test_each_generation_requires_its_own_module_before_binding_validation(self):
        for tuple_id in CM_POWER_TUPLES:
            platform, runtime = self.inputs(tuple_id)
            for module_id, module in self.modules.items():
                candidate = copy.deepcopy(runtime)
                candidate['native_modules'][0]['manifest'] = module
                with self.subTest(tuple=tuple_id, module=module_id), patch(
                        'phoeplatform.storage.verify_binding') as verify:
                    verify.return_value = {'storage': platform['requested']['storage']}
                    if module_id == tuple_id:
                        self.assertEqual(runtime_binding(platform, candidate), verify.return_value)
                        verify.assert_called_once_with(Path(runtime['storage_binding']['path']))
                    else:
                        with self.assertRaisesRegex(ValueError, 'runtime differs from the catalog component evidence'):
                            runtime_binding(platform, candidate)
                        verify.assert_not_called()

    def test_new_and_old_storage_identities_are_not_interchangeable(self):
        for tuple_id in CM_POWER_TUPLES:
            platform, runtime = self.inputs(tuple_id)
            platform['requested']['storage'] = copy.deepcopy(
                STANDARD8192 if tuple_id == CM_POWER_WAKE_TUPLE else PYTHON_SAMPLES_OFF8192)
            with self.subTest(tuple=tuple_id), patch('phoeplatform.storage.verify_binding') as verify:
                with self.assertRaisesRegex(ValueError, 'unsupported storage tuple'):
                    runtime_binding(platform, runtime)
                verify.assert_not_called()

    def test_modified_v5_identity_rejected_before_native_binding(self):
        changes = {'uuid': STANDARD8192['uuid'], 'resource_contract_sha256': STANDARD8192['resource_contract_sha256'],
                   'initial_container_sha256': '0'*64, 'logical_sha256': '0'*64,
                   'sectors': 16384, 'file_bytes': 33576960, 'transaction_protocol': 2}
        for key, value in changes.items():
            platform, runtime = self.inputs(CM_POWER_WAKE_TUPLE)
            platform['requested']['storage'][key] = value
            with self.subTest(key=key), patch('phoeplatform.storage.verify_binding') as verify:
                with self.assertRaisesRegex(ValueError, 'unsupported storage tuple'):
                    runtime_binding(platform, runtime)
                verify.assert_not_called()

    def test_missing_duplicate_or_changed_module_evidence_rejected(self):
        for name in ('no_module', 'duplicate_module', 'no_evidence', 'duplicate_evidence', 'changed_module'):
            platform, runtime = self.inputs(CM_POWER_WAKE_TUPLE)
            if name == 'no_module': runtime['native_modules'] = []
            if name == 'duplicate_module': runtime['native_modules'] *= 2
            if name == 'no_evidence': platform['evidence_files'] = []
            if name == 'duplicate_evidence': platform['evidence_files'] *= 2
            if name == 'changed_module':
                changed = self.root/'changed.json'
                changed.write_bytes(Path(runtime['native_modules'][0]['manifest']['path']).read_bytes()+b' ')
                runtime['native_modules'][0]['manifest'] = pin(changed)
            with self.subTest(case=name), patch('phoeplatform.storage.verify_binding') as verify:
                with self.assertRaises(ValueError): runtime_binding(platform, runtime)
                verify.assert_not_called()

    def test_actual_binding_result_must_match_new_template(self):
        platform, runtime = self.inputs(CM_POWER_WAKE_TUPLE)
        with patch('phoeplatform.storage.verify_binding', return_value={'storage': STANDARD8192}) as verify:
            with self.assertRaisesRegex(ValueError, 'runtime storage/request differs'):
                runtime_binding(platform, runtime)
            verify.assert_called_once()
        with patch('phoeplatform.storage.verify_binding', side_effect=ValueError('strict native proof rejected')):
            with self.assertRaisesRegex(ValueError, 'strict native proof rejected'):
                runtime_binding(platform, runtime)

    def test_unknown_tuple_cannot_reuse_new_storage_or_module(self):
        platform, runtime = self.inputs(CM_POWER_WAKE_TUPLE)
        platform['qualified_tuple_id'] += '-unreviewed'
        with patch('phoeplatform.storage.verify_binding') as verify:
            with self.assertRaisesRegex(ValueError, 'unsupported storage tuple'):
                runtime_binding(platform, runtime)
            verify.assert_not_called()

    def test_exact_module_content_may_retain_its_original_manifest_path(self):
        platform, runtime = self.inputs(CM_POWER_WAKE_TUPLE)
        original = self.root/'original-build-MODULE.json'
        original.write_bytes(Path(self.modules[CM_POWER_WAKE_TUPLE]['path']).read_bytes())
        runtime['native_modules'][0]['manifest'] = pin(original)
        with patch('phoeplatform.storage.verify_binding', return_value={'storage': PYTHON_SAMPLES_OFF8192}):
            self.assertEqual(runtime_binding(platform, runtime)['storage'], PYTHON_SAMPLES_OFF8192)
        original.write_bytes(original.read_bytes()+b' ')
        runtime['native_modules'][0]['manifest'] = pin(original)
        with patch('phoeplatform.storage.verify_binding') as verify:
            with self.assertRaisesRegex(ValueError, 'runtime differs from the catalog component evidence'):
                runtime_binding(platform, runtime)
            verify.assert_not_called()


class ExactCandidateCatalog(unittest.TestCase):
    def test_all_existing_catalog_content_is_unchanged(self):
        data = copy.deepcopy(catalog())
        data['additional_offline_tuples'] = [x for x in data['additional_offline_tuples']
                                             if x['id'] != CM_POWER_WAKE_TUPLE]
        encoded = json.dumps(data, sort_keys=True, separators=(',', ':')).encode()
        self.assertEqual(hashlib.sha256(encoded).hexdigest(),
                         '1eae186ad6d79484707d9b9eb27c2a6138b8952a3d1a21ecf157490b947c991f')

    def test_new_candidate_is_exact_and_diagnostic_only(self):
        request = example_request(CM_POWER_WAKE_TUPLE)
        self.assertEqual(request['storage'], PYTHON_SAMPLES_OFF8192)
        self.assertEqual(request['layout_id'], 'cm32-cm24-si34-standard8192-power1800-stack-irq-wake-v4')
        report = diagnose(request)
        self.assertEqual(report['qualified_tuple_id'], CM_POWER_WAKE_TUPLE)
        for key in ('offline_model_build_allowed', 'model_execution_authorized', 'physical_launch_allowed'):
            self.assertIs(report[key], False)
        capabilities = report['historically_observed_capabilities']
        for key in ('full_functionality_qualified', 'postwake_ordinary_input_qualified',
                    'modern_deep_sleep_whole_system_qualified', 'physical_execution_qualified',
                    'new_136_byte_finalizer_replay_qualified'):
            self.assertIs(capabilities[key], False)

    def test_crossed_catalog_layout_storage_rejected(self):
        old = example_request(CM_POWER_IRQ_TUPLE)
        new = example_request(CM_POWER_WAKE_TUPLE)
        for request, storage in ((old, new['storage']), (new, old['storage'])):
            mixed = copy.deepcopy(request)
            mixed['storage'] = storage
            self.assertFalse(diagnose(mixed)['configuration_recognized'])
            with self.assertRaises(PlatformError) as error:
                require_offline_build(mixed, {})
            self.assertEqual(error.exception.code, 'UNSUPPORTED_CONFIGURATION')

    def test_missing_or_changed_new_module_or_components_cannot_admit_build(self):
        from phoeplatform import file_pin
        directory = ROOT/f'evidence/si34-cm-power-functional/{CM_POWER_EVIDENCE[CM_POWER_WAKE_TUPLE]}'
        for name in ('MODULE.json', 'COMPONENTS.json'):
            for missing in (True, False):
                def guarded_pin(path):
                    if Path(path) == directory/name:
                        if missing: raise FileNotFoundError('missing candidate evidence')
                        return dict(path=str(path), bytes=1, sha256='0'*64)
                    return file_pin(path)
                with self.subTest(name=name, missing=missing), patch('phoeplatform.file_pin', side_effect=guarded_pin):
                    with self.assertRaises(PlatformError) as error:
                        require_offline_build(example_request(CM_POWER_WAKE_TUPLE), {})
                    self.assertEqual(error.exception.code, 'EVIDENCE_UNREADABLE' if missing else 'EVIDENCE_MISMATCH')

    def test_component_evidence_is_for_exact_new_module_and_keeps_scope(self):
        from phoeplatform import file_pin
        directory = ROOT/f'evidence/si34-cm-power-functional/{CM_POWER_EVIDENCE[CM_POWER_WAKE_TUPLE]}'
        components = json.loads((directory/'COMPONENTS.json').read_text())
        # COMPONENTS keeps its immutable original build path. The catalog copy
        # binds the same MODULE bytes; runtime_binding makes this same content
        # comparison after checking the runtime manifest's own full path pin.
        current = file_pin(directory/'MODULE.json')
        self.assertEqual({k: components['module'][k] for k in ('bytes', 'sha256')},
                         {k: current[k] for k in ('bytes', 'sha256')})
        self.assertIs(components['passed'], True)
        self.assertIs(components['all_inputs_unchanged'], True)
        for name in ('ordinary_wake_qualified', 'whole_model_executed', 'physical_execution',
                     'native_allocator_executed', 'normal_file_entry_executed'):
            self.assertIs(components['scope'][name], False)

    def test_pinned_seed_identity_has_exact_native_config_bytes(self):
        binding = json.loads((ROOT/'evidence/si34-resource-profile/20261210/v5-seeded16/STORAGE-BINDING.json').read_text())
        self.assertEqual(binding['storage'], PYTHON_SAMPLES_OFF8192)
        self.assertEqual(config_identity(binding), bytes.fromhex(PYTHON_SAMPLES_OFF8192['uuid'])+struct.pack('<II', 1, 8192))


if __name__ == '__main__': unittest.main()
