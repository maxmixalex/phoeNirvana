"""Real pinned resource regressions; no guest, NAND, or inner filesystem writes."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
from lean import resource_profiles as profiles
from lean.sample_package import export_samples
import si34_manage as management


class RealSamples(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        source = os.environ.get('PHOE_SAMPLE_SOURCE')
        if not source:
            raise unittest.SkipTest('set PHOE_SAMPLE_SOURCE to the exact legally acquired PNRS/raw resource')
        cls.storage = tempfile.TemporaryDirectory()
        cls.base = Path(cls.storage.name)
        cls.source = cls.base / 'original.pnrs'
        shutil.copyfile(source, cls.source)
        cls.original = cls.source.read_bytes()
        cls.profile = cls.base / 'profile' / 'PROFILE.json'
        profiles.build(cls.source, cls.profile.parent, 'Standard', sample_policy='retain')
        cls.profile_bytes = cls.profile.read_bytes()
        members = profiles.validated_members(profiles.source_payload(cls.original))
        cls.zip_bytes = members['samples.zip']
        cls.samples = {x.filename: b for x, b in profiles.read_members(cls.zip_bytes)}

    @classmethod
    def tearDownClass(cls):
        cls.storage.cleanup()

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(dir=self.base)
        self.root = Path(self.temp.name)
        self.destination = self.root / 'export'

    def tearDown(self):
        self.assertEqual(self.source.read_bytes(), self.original)
        self.assertEqual(self.profile.read_bytes(), self.profile_bytes)
        self.temp.cleanup()

    def test_actual_all_16_bytes_and_original_copy_manifest(self):
        result = export_samples(self.profile, self.destination)
        manifest = result['manifest']
        self.assertEqual(len(manifest['documents']), 16)
        self.assertEqual(manifest['document_bytes'], 1878756)
        self.assertEqual(len(list(self.destination.iterdir())), 18)
        self.assertEqual((self.destination/'COPYSAMPLES.txt').read_bytes(), self.samples['copysamples'])
        for row in manifest['documents']:
            content = (self.destination/row['export_name']).read_bytes()
            self.assertEqual(content, self.samples[row['source_member']])
            self.assertEqual(hashlib.sha256(content).hexdigest(), row['sha256'])
        self.assertFalse(manifest['inner_filesystem_import_implemented'])
        self.assertFalse(manifest['user_documents_enumerated'])
        self.assertFalse(manifest['container_opened'])

    def test_same_title_different_locale_bytes_remain_distinct(self):
        rows = export_samples(self.profile, self.destination, locales=['en', 'en_GB'])['manifest']['documents']
        same = [r for r in rows if r['suggested_document_name'] == 'Getting Started.tns']
        self.assertEqual(len(rows), 3)
        self.assertEqual(len(same), 2)
        self.assertEqual(len({r['export_name'] for r in same}), 2)
        self.assertEqual(len({r['sha256'] for r in same}), 2)
        self.assertFalse((self.destination/'Getting Started.tns').exists())

    def test_bad_locale_and_traversal_fail_before_output(self):
        for values in (['../en'], ['en/en'], ['zz'], ['en', 'en']):
            with self.assertRaises(ValueError):
                export_samples(self.profile, self.destination, locales=values)
            self.assertFalse(self.destination.exists())

    def test_forged_profile_and_source_member_fail_before_output(self):
        original = json.loads(self.profile_bytes)
        for mutation in ('member', 'hash', 'flag'):
            changed = json.loads(self.profile_bytes)
            if mutation == 'member': changed['sample_dependency_edges'][0]['resource'][1] = '../victim.tns'
            elif mutation == 'hash': changed['sample_dependency_edges'][0]['sha256'] = '0'*64
            else: changed['samples_retained'] = False
            try:
                self.profile.write_text(json.dumps(changed))
                with self.assertRaises(ValueError): export_samples(self.profile, self.destination)
                self.assertFalse(self.destination.exists())
            finally:
                self.profile.write_bytes(self.profile_bytes)

    def test_existing_user_directory_and_publication_race_never_replace(self):
        self.destination.mkdir()
        user = self.destination/'Getting Started.tns';user.write_bytes(b'user content')
        with self.assertRaises(FileExistsError): export_samples(self.profile, self.destination)
        self.assertEqual(user.read_bytes(), b'user content')
        raced = self.root/'race'
        def hook(event):
            if event == 'before_publish':
                raced.mkdir();(raced/'Getting Started.tns').write_bytes(b'user race')
        with self.assertRaises(FileExistsError): export_samples(self.profile, raced, _hook=hook)
        self.assertEqual((raced/'Getting Started.tns').read_bytes(), b'user race')

    def test_symlink_source_ancestor_and_destination_refused(self):
        alias = self.root/'alias';alias.symlink_to(self.profile.parent, target_is_directory=True)
        with self.assertRaises(OSError): export_samples(alias/'PROFILE.json', self.destination)
        self.destination.symlink_to(self.root/'missing')
        with self.assertRaises(FileExistsError): export_samples(self.profile, self.destination)
        self.assertTrue(self.destination.is_symlink())

    def test_changed_profile_after_validation_never_publishes(self):
        def hook(event):
            if event == 'before_publish': self.profile.write_bytes(self.profile_bytes+b' ')
        try:
            with self.assertRaises(ValueError): export_samples(self.profile, self.destination, _hook=hook)
            self.assertFalse(self.destination.exists())
        finally:
            self.profile.write_bytes(self.profile_bytes)

    def test_modified_staged_payload_never_publishes(self):
        def hook(event):
            if event == 'before_publish':
                stage = next(self.root.glob('.pnst-stage-*'))
                (stage/'en__sample000003.tns').write_bytes(b'changed')
        with self.assertRaises(ValueError): export_samples(self.profile, self.destination, _hook=hook)
        self.assertFalse(self.destination.exists())

    def test_write_failure_leaves_no_public_package(self):
        with patch('lean.sample_package.write_all', side_effect=OSError(28, 'test ENOSPC')):
            with self.assertRaises(OSError): export_samples(self.profile, self.destination)
        self.assertEqual(list(self.root.iterdir()), [])

    def test_after_publication_error_retains_complete_package(self):
        def hook(event):
            if event == 'after_publish': raise OSError(5, 'test publication acknowledgement failure')
        with self.assertRaises(management.PublishedError):
            export_samples(self.profile, self.destination, locales=['zh_CN'], _hook=hook)
        self.assertEqual(set(p.name for p in self.destination.iterdir()),
                         {'COPYSAMPLES.txt', 'MANIFEST.json', 'zh_CN__sample000014.tns'})
        self.assertEqual((self.destination/'zh_CN__sample000014.tns').read_bytes(),
                         self.samples['locales/zh_CN/sample000014.tns'])

    def test_actual_manager_cli_locale_and_failure_exit(self):
        command = [sys.executable, str(ROOT/'tools/si34_manage.py'), 'export-samples',
                   str(self.profile), str(self.destination), '--locale', 'zh_CN']
        done = subprocess.run(command, text=True, capture_output=True)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(json.loads(done.stdout)['manifest']['selected_locales'], ['zh_CN'])
        retry = subprocess.run(command, text=True, capture_output=True)
        self.assertEqual(retry.returncode, 1)
        self.assertFalse(json.loads(retry.stderr)['success'])


if __name__ == '__main__':
    unittest.main()
