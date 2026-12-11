"""Exact v5 offline staging inputs; no formatter, native component or model."""
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/'tools'), str(ROOT/'host')]
import si34_install as install
from lean.python_library_profiles import PYTHON_LIBRARIES


@unittest.skipUnless(os.environ.get('PHOE_V5_PROFILE'), 'requires the exact completed v5 profile')
class V5OfflineInventory(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.temp.cleanup)
        cls.directory = Path(cls.temp.name)/'profile'
        cls.directory.mkdir()
        original = Path(os.environ['PHOE_V5_PROFILE'])
        cls.record = json.loads(original.read_text())
        for name in ['PROFILE.json', 'INVENTORY.json', *[r['path'] for r in cls.record['files']]]:
            shutil.copyfile(original.parent/name, cls.directory/name)
        cls.profile = cls.directory/'PROFILE.json'

    def test_exact_seven_files_and_separate_base_identity(self):
        record, files = install.profile_inventory(self.profile)
        resources = [r for r in files if r['role'] == 'resource-payload']
        self.assertEqual(record['schema'], 'phoe-resource-profile/5-python-libraries-samples-off')
        self.assertEqual(record['base_profile'], self.record['base_profile'])
        self.assertEqual(record['contract_sha256'], self.record['contract_sha256'])
        self.assertEqual(len(resources), 7)
        self.assertEqual(sum(r['source']['bytes'] for r in resources), 3978841)
        self.assertEqual([r['inner_target'] for r in resources[2:]],
                         ['A:\\documents\\PyLib\\'+name for name in PYTHON_LIBRARIES])
        self.assertEqual([(r['source']['bytes'], r['source']['sha256']) for r in resources[2:]],
                         list(PYTHON_LIBRARIES.values()))
        self.assertEqual(len({r['destination'] for r in files}), 9)
        self.assertTrue(record['experimental'])

    def test_v5_validators_are_added_to_exact_staging_source_closure(self):
        record, _ = install.profile_inventory(self.profile)
        actual = install.source_paths(record, True)
        legacy = install.source_paths(dict(name='Standard'), True)
        added = {'tools/lean/python_samples_off_profiles.py',
                 'tools/lean/python_library_profiles.py', 'tools/lean/runtime_oracles.py'}
        self.assertEqual(set(actual)-set(legacy), added)
        self.assertEqual(len(actual), len(set(actual)))
        for path in added:
            self.assertGreater(install.pin(ROOT/path)['bytes'], 0)

    def test_legacy_samples_off_inventory_and_source_contract_unchanged(self):
        base = Path(self.record['base_profile']['path'])
        record, files = install.profile_inventory(base)
        self.assertNotIn('schema', record)
        self.assertNotIn('base_profile', record)
        self.assertEqual(len([r for r in files if r['role'] == 'resource-payload']), 2)
        expected = install.SOURCES + ['tools/lean/'+name for name in
            ('resource_profiles.py', 'runtime_references.py', 'sample_optional.py')]
        expected += ['legacy/CM24/source/boot/tools/resource_payload.py',
                     'host/phoedisk/__init__.py', 'host/phoedisk/store.py']
        self.assertEqual(install.source_paths(record, True), expected)

    def test_wrong_schema_or_base_identity_cannot_enter_v5_path(self):
        before = self.profile.read_bytes()
        try:
            for value in ('unknown', 'phoe-resource-profile/2', 'phoe-resource-profile/4-python-libraries'):
                body = json.loads(before); body['schema'] = value
                self.profile.write_text(json.dumps(body))
                with self.subTest(schema=value), self.assertRaises(ValueError):
                    install.profile_inventory(self.profile)
            body = json.loads(before); body['base_profile']['sha256'] = '0'*64
            self.profile.write_text(json.dumps(body))
            with self.assertRaisesRegex(ValueError, 'base profile pin changed'):
                install.profile_inventory(self.profile)
        finally:
            self.profile.write_bytes(before)

    def test_missing_or_same_size_changed_library_rejected_without_repair(self):
        path = self.directory/'ti_system.tns'; before = path.read_bytes()
        try:
            changed = before[:-1]+bytes([before[-1] ^ 1]); path.write_bytes(changed)
            with self.assertRaisesRegex(ValueError, 'combined payload changed'):
                install.profile_inventory(self.profile)
            self.assertEqual(path.read_bytes(), changed)
            path.unlink()
            with self.assertRaises(FileNotFoundError): install.profile_inventory(self.profile)
            self.assertFalse(path.exists())
        finally:
            path.write_bytes(before)

    def test_manifest_library_omission_is_rejected(self):
        before = self.profile.read_bytes()
        try:
            body = json.loads(before); body['files'].pop()
            self.profile.write_text(json.dumps(body))
            with self.assertRaisesRegex(ValueError, 'differs from verified base'):
                install.profile_inventory(self.profile)
        finally:
            self.profile.write_bytes(before)


if __name__ == '__main__':
    unittest.main()
