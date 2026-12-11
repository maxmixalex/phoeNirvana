"""Manifest rejection must precede native imports, output creation and disk writes."""
import copy
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/'tools'), str(ROOT/'host')]
import si34_log_resource_manifest as admission


class ExactResourceManifest(unittest.TestCase):
    def test_original_library_constants_and_all_known_modes(self):
        from lean.python_library_profiles import PYTHON_LIBRARIES
        self.assertEqual(admission.LIBRARIES, PYTHON_LIBRARIES)
        for phase in ('empty-create', 'empty-reopen', 'write', 'written-reopen'):
            self.assertEqual(admission.validate_rows([], phase), 'proof-empty')
        for policy in ('retain', 'samples-off'):
            for libraries in (False, True):
                rows = admission.expected_files(policy, libraries)
                for phase in ('seed-import', 'empty-reopen'):
                    self.assertEqual(admission.validate_rows(rows, phase),
                                     ('libraries-' if libraries else 'legacy-')+policy)

    def test_empty_and_resource_modes_cannot_be_swapped(self):
        with self.assertRaises(ValueError):
            admission.validate_rows([], 'seed-import')
        for phase in ('empty-create', 'write', 'written-reopen', 'unknown'):
            with self.subTest(phase=phase), self.assertRaises(ValueError):
                admission.validate_rows(admission.expected_files('samples-off', True), phase)

    def test_duplicate_missing_extra_reordered_and_variant_paths_rejected(self):
        original = admission.expected_files('samples-off', True)
        cases = [original+[original[-1]], original[:-1], original[1:], list(reversed(original))]
        for path in ('A:\\documents\\PyLib\\..\\ti_system.tns',
                     'A:/documents/PyLib/ti_system.tns', 'A:\\documents\\pylib\\ti_system.tns',
                     'A:\\documents\\PyLib\\user.tns'):
            rows = copy.deepcopy(original); rows[-1]['path'] = path; cases.append(rows)
        for rows in cases:
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                admission.validate_rows(rows, 'seed-import')

    def test_size_hash_record_fields_and_types_are_exact(self):
        for key, value in [('bytes', 2415), ('bytes', True), ('bytes', '2416'),
                           ('sha256', '0'*64), ('sha256', admission.LIBRARIES['ti_system.tns'][1].upper()),
                           ('extra', 'ignored')]:
            rows = admission.expected_files('samples-off', True); rows[-1][key] = value
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                admission.validate_rows(rows, 'seed-import')

    def test_bounded_regular_json_and_duplicate_fields(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); path = root/'manifest.json'
            path.write_text(json.dumps(admission.expected_files('samples-off', True)))
            rows, receipt = admission.load_manifest(path, 'seed-import')
            self.assertEqual(len(rows), 7)
            self.assertEqual(receipt['resource_count'], 7)
            self.assertFalse(receipt['native_actions_started'])
            before = path.read_bytes()
            self.assertEqual(receipt['manifest']['bytes'], len(before))
            link = root/'link'; link.symlink_to(path)
            with self.assertRaises(ValueError): admission.load_manifest(link, 'seed-import')
            path.write_text('[{"path":"x","path":"y","bytes":1,"sha256":"z"}]')
            with self.assertRaisesRegex(ValueError, 'duplicate JSON'):
                admission.load_manifest(path, 'seed-import')
            path.write_bytes(b' '*4097)
            with self.assertRaisesRegex(ValueError, 'bounded regular'):
                admission.load_manifest(path, 'seed-import')

    def test_worker_rejects_invalid_manifest_before_any_output_or_native_dependency(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); manifest = root/'manifest.json'; volume = root/'input.sqlite'
            volume.write_bytes(b'unchanged sentinel; never a native volume')
            command = [sys.executable, '-B', str(ROOT/'tools/si34_log_seed_worker.py')]
            for flag in ('raw', 'j4', 'elf', 'python-deps'):
                command += ['--'+flag, str(root/'deliberately-absent')]
            command += ['--logical-volume', str(volume), '--resource-manifest', str(manifest),
                        '--log-phase', 'seed-import', '--output', str(root/'output'), '--run-dir', str(root/'run')]
            cases = [[], admission.expected_files('samples-off', True)[:-1]]
            changed = admission.expected_files('samples-off', True); changed[-1]['sha256'] = '0'*64; cases.append(changed)
            for rows in cases:
                manifest.write_text(json.dumps(rows)); before = manifest.read_bytes()
                result = subprocess.run(command, capture_output=True, text=True, timeout=10)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('ValueError', result.stderr)
                self.assertNotIn('ModuleNotFoundError', result.stderr)
                self.assertNotIn('FileNotFoundError', result.stderr)
                self.assertFalse((root/'output').exists())
                self.assertFalse((root/'run').exists())
                self.assertEqual(volume.read_bytes(), b'unchanged sentinel; never a native volume')
                self.assertEqual(manifest.read_bytes(), before)


@unittest.skipUnless(os.environ.get('PHOE_SEED_PROOF'), 'requires exact completed old seed proof inputs')
class SourceClosure(unittest.TestCase):
    def test_helper_pin_is_required_and_exact_current_source(self):
        from si34_log_seed import check_sources
        from phoeplatform.storage import pin
        inputs = json.loads(Path(os.environ['PHOE_SEED_PROOF']).read_text())['inputs']
        for key, name in [('manager', 'tools/si34_log_seed.py'), ('worker', 'tools/si34_log_seed_worker.py'),
                          ('rtc_support', 'tools/si34_log_seed_rtc.py'), ('logical_backend', 'host/phoedisk/store.py'),
                          ('resource_manifest_admission', 'tools/si34_log_resource_manifest.py')]:
            inputs[key] = pin(ROOT/name)
        check_sources(inputs)
        missing = dict(inputs); missing.pop('resource_manifest_admission')
        with self.assertRaisesRegex(ValueError, 'seed source closure'):
            check_sources(missing)
        changed = copy.deepcopy(inputs); changed['resource_manifest_admission']['sha256'] = '0'*64
        with self.assertRaises(ValueError): check_sources(changed)


@unittest.skipUnless(os.environ.get('PHOE_HISTORICAL_SEED_MAPPING'),
                     'requires explicit exact historical proof and current-validator mapping')
class HistoricalProofContract(unittest.TestCase):
    def setUp(self):
        import si34_log_seed
        from si34_source_evidence_mapping import SourceEvidenceMapping
        from phoeplatform.storage import pin
        self.seed, self.pin, self.mapping_type = si34_log_seed, pin, SourceEvidenceMapping
        self.mapping_pin = pin(Path(os.environ['PHOE_HISTORICAL_SEED_MAPPING']))
        self.mapping = SourceEvidenceMapping(self.mapping_pin)
        self.proof_pin = self.mapping.record['proofs']['seed'][0]
        self.proof = json.loads(Path(self.proof_pin['path']).read_text())
        self.mapping.bind_seed(self.proof, self.proof_pin, self.proof['inputs'], ROOT)

    def test_real_nine_source_proof_preserves_original_four_phase_contract(self):
        paths = [Path(self.proof_pin['path'])] + [Path(row['result']['path'])
                 for row in self.proof['phases'].values()]
        before = [self.pin(path) for path in paths]
        self.assertEqual(len(self.proof['inputs']), 9)
        actual = self.seed.verify_seed_proof(paths[0], source_relocation=self.mapping)
        self.assertEqual(actual, self.proof)
        self.assertEqual([self.pin(path) for path in paths], before)
        for path in paths[1:]:
            result = json.loads(path.read_text())
            self.assertFalse({'resource_admission', 'resource_manifest_unchanged',
                              'resource_manifest_admission_source'} & set(result))

    def test_nine_sources_need_bound_exact_mapping_and_ten_cannot_use_mapping(self):
        inputs = self.proof['inputs']
        self.seed.check_sources(inputs, source_relocation=self.mapping)
        with self.assertRaisesRegex(ValueError, 'seed source closure'):
            self.seed.check_sources(inputs)
        new = dict(inputs, resource_manifest_admission=self.pin(ROOT/'tools/si34_log_resource_manifest.py'))
        with self.assertRaisesRegex(ValueError, 'seed source closure'):
            self.seed.check_sources(new, source_relocation=self.mapping)
        unbound = self.mapping_type(self.mapping_pin)
        with self.assertRaisesRegex(ValueError, 'unbound'):
            self.seed.check_sources(inputs, source_relocation=unbound)
        class FakeMapping:
            repo = ROOT
        with self.assertRaisesRegex(ValueError, 'explicit seed source mapping'):
            self.seed.check_sources(inputs, source_relocation=FakeMapping())

    def test_historical_phase_cannot_gain_any_new_admission_field(self):
        original = self.proof['phases']['empty-create']
        body = json.loads(Path(original['result']['path']).read_text())
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)/'mixed-negative-result.json'
            for field in ('resource_admission', 'resource_manifest_unchanged',
                          'resource_manifest_admission_source'):
                changed = dict(body); changed[field] = True
                path.write_text(json.dumps(changed)); row = dict(original, result=self.pin(path))
                with self.subTest(field=field), self.assertRaisesRegex(ValueError, 'cannot acquire'):
                    self.seed.verify_phase(row, 'empty-create', self.proof['inputs'],
                        self.proof['resource_manifest'], source_relocation=self.mapping)

    def test_missing_admission_does_not_select_historical_mode(self):
        with self.assertRaisesRegex(ValueError, 'pre-native resource manifest admission'):
            self.seed.verify_phase(self.proof['phases']['empty-create'], 'empty-create',
                self.proof['inputs'], self.proof['resource_manifest'])


if __name__ == '__main__':
    unittest.main()
