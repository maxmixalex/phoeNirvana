"""Independent samples-off/library composition boundaries; no ARM execution."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/'tools'), str(ROOT/'host')]
from lean import python_samples_off_profiles as combined
from lean import python_library_profiles as libraries
from lean import resource_profiles as legacy
from lean.runtime_oracles import load as load_oracles, check_proof
from si34_log_seed import resources


@unittest.skipUnless(os.environ.get('PHOE_SAMPLE_BASE_PROFILE'), 'requires exact legacy samples-off profile')
class SamplesOffLibraries(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.temporary.cleanup)
        cls.root = Path(cls.temporary.name)
        source = Path(os.environ['PHOE_SAMPLE_BASE_PROFILE'])
        record = legacy.verify(source)
        cls.base = cls.root/'base'
        cls.base.mkdir()
        for name in ['PROFILE.json', 'INVENTORY.json', *[r['path'] for r in record['files']]]:
            shutil.copyfile(source.parent/name, cls.base/name)
        cls.output = cls.root/'combined'
        combined.build(cls.base/'PROFILE.json', cls.output, samples_off_python_libraries=True)

    def test_exact_base_two_files_and_original_five_documents(self):
        actual = combined.verify(self.output/'PROFILE.json')
        base = legacy.verify(self.base/'PROFILE.json')
        self.assertEqual(actual['files'][:2], base['files'])
        self.assertEqual(len(actual['files']), 7)
        self.assertEqual(sum(r['bytes'] for r in actual['files']), 3978841)
        self.assertEqual(actual['measurements']['bytes_saved_against_retained_python_library_profile'], 1881973)
        for row in base['files']:
            self.assertEqual((self.output/row['path']).read_bytes(), (self.base/row['path']).read_bytes())
        self.assertEqual(resources(self.output/'PROFILE.json'), [
            dict(path=x['target'].replace('/', '\\'), bytes=x['bytes'], sha256=x['sha256'])
            for x in actual['files']])
        self.assertFalse(actual['python_libraries']['ordinary_import_qualified'])

    def test_original_samples_off_oracle_is_independent_and_unchanged(self):
        record = combined.verify(self.output/'PROFILE.json')
        base, _, proof = load_oracles(record['source_file']['path'], record['base_profile']['path'],
                                     experimental_empty_copy_list=True)
        check_proof(proof)
        self.assertEqual(base['files'], record['files'][:2])
        self.assertEqual(proof['profile_contract'], record['base_resource_contract_sha256'])
        self.assertTrue(proof['J_embed_and_direct_I_original'])

    def test_old_base_manifest_tampering_is_rejected(self):
        path = self.base/'PROFILE.json'; before = path.read_bytes()
        try:
            changed = json.loads(before); changed['samples_retained'] = True
            path.write_bytes(legacy.canonical(changed))
            with self.assertRaisesRegex(ValueError, 'base profile pin changed'):
                combined.verify(self.output/'PROFILE.json')
        finally:
            path.write_bytes(before)

    def test_old_base_payload_tampering_is_rejected(self):
        path = self.base/'phoe-os.tcc2'; before = path.read_bytes()
        try:
            path.write_bytes(before[:-1]+bytes([before[-1] ^ 1]))
            with self.assertRaisesRegex(ValueError, 'payload changed'):
                combined.verify(self.output/'PROFILE.json')
        finally:
            path.write_bytes(before)

    def test_library_same_size_tampering_and_omission_are_rejected(self):
        path = self.output/'ti_system.tns'; before = path.read_bytes()
        try:
            path.write_bytes(before[:-1]+bytes([before[-1] ^ 1]))
            with self.assertRaisesRegex(ValueError, 'combined payload changed'):
                combined.import_specs(self.output/'PROFILE.json')
            path.unlink()
            with self.assertRaises(FileNotFoundError):
                combined.import_specs(self.output/'PROFILE.json')
        finally:
            path.write_bytes(before)

    def test_manifest_omission_or_old_v4_label_is_rejected(self):
        path = self.output/'PROFILE.json'; before = path.read_bytes()
        with self.assertRaises(ValueError):
            libraries.verify(path)
        try:
            changed = json.loads(before); changed['files'].pop()
            path.write_bytes(legacy.canonical(changed))
            with self.assertRaisesRegex(ValueError, 'differs from verified base'):
                combined.verify(path)
            changed = json.loads(before); changed['schema'] = libraries.PYTHON_SCHEMA
            path.write_bytes(legacy.canonical(changed))
            with self.assertRaises(ValueError):
                resources(path)
        finally:
            path.write_bytes(before)

    def test_build_requires_explicit_option_and_exact_old_base(self):
        target = self.root/'rejected'
        with self.assertRaisesRegex(ValueError, 'explicit samples-off'):
            combined.build(self.base/'PROFILE.json', target)
        self.assertFalse(target.exists())
        with self.assertRaises(ValueError):
            combined.build(self.output/'PROFILE.json', target, samples_off_python_libraries=True)
        self.assertFalse(target.exists())
        retained = self.root/'valid-but-wrong-retain-base'
        source = Path(legacy.verify(self.base/'PROFILE.json')['source_file']['path'])
        libraries.build(source, retained, 'Standard', sample_policy='retain')
        self.assertTrue(legacy.verify(retained/'PROFILE.json')['samples_retained'])
        with self.assertRaisesRegex(ValueError, 'exact legacy samples-off base'):
            combined.build(retained/'PROFILE.json', target, samples_off_python_libraries=True)
        self.assertFalse(target.exists())

    def test_native_builder_rejects_missing_or_conflicting_explicit_options_before_output(self):
        target = self.root/'rejected-native'
        command = [sys.executable, '-B', str(ROOT/'tools/rebuild_si34_python_library_volume.py')]
        for flag in ('archive', 'reference', 'python-deps', 'raw', 'j4', 'resources'):
            command += ['--'+flag, '/intentionally-not-resolved']
        command += ['--directory', str(target), '--resource-profile', str(self.output/'PROFILE.json'), '--prepare-only']
        for options in ([], ['--python-libraries-samples-off'],
                        ['--python-libraries', '--python-libraries-samples-off', '--experimental-empty-copy-list']):
            with self.subTest(options=options):
                run = subprocess.run(command+options, capture_output=True, text=True, timeout=10)
                self.assertNotEqual(run.returncode, 0)
                self.assertIn('explicit', run.stderr)
                self.assertFalse(target.exists())


if __name__ == '__main__':
    unittest.main()
