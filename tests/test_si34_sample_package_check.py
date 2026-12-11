"""Actual pinned PNRS package checks; no C, ARM, volume or device execution."""
import copy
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

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tools'))
from lean import resource_profiles as profiles
from lean.sample_package import export_samples
from lean.check_sample_package import check_samples, json_object
from si34_manage import canonical


class PackageChecks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        path=os.environ.get('PHOE_SAMPLE_SOURCE')
        if not path:raise unittest.SkipTest('PHOE_SAMPLE_SOURCE exact original required')
        cls.source=Path(path)
        cls.source_pin=profiles.identity(cls.source.read_bytes())
        cls.temp=tempfile.TemporaryDirectory()
        cls.base=Path(cls.temp.name)
        cls.profile=cls.base/'profile'/'PROFILE.json'
        profiles.build(cls.source,cls.profile.parent,'Standard',sample_policy='retain')
        cls.reference=cls.base/'reference'
        cls.export=export_samples(cls.profile,cls.reference)
        cls.optional=None
        code=os.environ.get('PHOE_SAMPLE_CODE')
        if code:
            p=cls.base/'optional-profile'
            profiles.build(cls.source,p,'Standard',sample_policy='experimental-empty-copy-list',copy_code_source=code)
            cls.optional=export_samples(p/'PROFILE.json',cls.base/'optional-package')

    @classmethod
    def tearDownClass(cls):
        assert profiles.identity(cls.source.read_bytes())==cls.source_pin
        cls.temp.cleanup()

    def setUp(self):
        self.tempfile=tempfile.TemporaryDirectory(dir=self.base)
        self.root=Path(self.tempfile.name)
        self.package=self.root/'package'
        shutil.copytree(self.reference,self.package)
        self.receipt=self.root/'receipt.json'
        self.receipt.write_bytes(canonical(self.export))

    def tearDown(self):self.tempfile.cleanup()

    def check(self,**kw):return check_samples(self.package,receipt=self.receipt,**kw)

    def trusted_mutation(self,fn):
        m=json.loads((self.package/'MANIFEST.json').read_bytes());fn(m)
        b=canonical(m);(self.package/'MANIFEST.json').write_bytes(b)
        return hashlib.sha256(b).hexdigest()

    def test_actual_full_receipt_hash_and_legacy_receipt(self):
        before={p.name:p.read_bytes() for p in self.package.iterdir()}
        a=self.check();self.assertEqual(len(a['documents']),16);self.assertEqual(a['document_bytes'],1878756)
        self.assertFalse(a['original_firmware_opened']);self.assertFalse(a['source_profile_revalidated'])
        self.assertFalse(a['optional_resource_removal_qualified']);self.assertFalse(a['system_or_UI_qualification'])
        check_samples(self.package,expected_manifest_sha256=self.export['manifest_pin']['sha256'])
        old=copy.deepcopy(self.export);del old['manifest_pin'];self.receipt.write_bytes(canonical(old));self.check()
        self.assertEqual(before,{p.name:p.read_bytes() for p in self.package.iterdir()})

    def test_selected_locales_same_title_remain_distinct(self):
        dest=self.root/'english';r=export_samples(self.profile,dest,locales=['en','en_GB'])
        self.receipt.write_bytes(canonical(r));out=check_samples(dest,receipt=self.receipt)
        self.assertEqual(len(out['documents']),3)
        same=[x for x in out['documents'] if x['suggested_document_name']=='Getting Started.tns']
        self.assertEqual(len({x['sha256'] for x in same}),2)

    def test_actual_optional_package_still_original_samples(self):
        if self.optional is None:self.skipTest('PHOE_SAMPLE_CODE exact CM24 required for experimental package')
        self.receipt.write_bytes(canonical(self.optional))
        out=check_samples(self.base/'optional-package',receipt=self.receipt)
        self.assertEqual(len(out['documents']),16)
        self.assertFalse(out['inner_filesystem_import_implemented'])
        self.assertFalse(out['optional_resource_removal_qualified'])

    def test_valid_package_does_not_need_old_profile_paths(self):
        moved=self.base/'profile-unavailable'
        self.profile.parent.rename(moved)
        try:self.check()
        finally:moved.rename(self.profile.parent)

    def test_damaged_bytes_and_synced_manifest_cannot_replace_external_receipt(self):
        name=self.export['manifest']['documents'][0]['export_name'];p=self.package/name
        data=p.read_bytes();p.write_bytes(data[:-1]+bytes([data[-1]^1]))
        with self.assertRaisesRegex(ValueError,'document bytes differ'):self.check()
        self.trusted_mutation(lambda m:m['documents'][0].update(sha256=hashlib.sha256(p.read_bytes()).hexdigest()))
        with self.assertRaisesRegex(ValueError,'external manifest identity differs'):self.check()

    def test_exact_member_set_missing_extra_directory_symlink(self):
        name=self.export['manifest']['documents'][0]['export_name'];p=self.package/name;raw=p.read_bytes()
        p.unlink()
        with self.assertRaisesRegex(ValueError,'member set differs'):self.check()
        p.write_bytes(raw)
        extra=self.package/'unexpected';extra.mkdir()
        with self.assertRaisesRegex(ValueError,'member set differs'):self.check()
        extra.rmdir();extra.write_bytes(b'foreign')
        with self.assertRaisesRegex(ValueError,'member set differs'):self.check()
        extra.unlink();p.unlink();p.symlink_to(self.reference/name)
        with self.assertRaises(OSError):self.check()

    def test_path_escape_duplicate_and_locale_semantics_rejected(self):
        original=(self.package/'MANIFEST.json').read_bytes()
        mutations=[lambda m:m['documents'][0].update(export_name='../outside.tns'),
                   lambda m:m['documents'][0].update(source_member='locales/../outside.tns'),
                   lambda m:m['documents'][0].update(locale='zz'),
                   lambda m:m['documents'].append(m['documents'][0]),
                   lambda m:m['selected_locales'].append(m['selected_locales'][0]),
                   lambda m:m.update(optional_resource_removal_qualified=True),
                   lambda m:m.update(document_bytes=True)]
        for fn in mutations:
            with self.subTest(mutation=repr(fn)):
                (self.package/'MANIFEST.json').write_bytes(original);sha=self.trusted_mutation(fn)
                with self.assertRaises(ValueError):check_samples(self.package,expected_manifest_sha256=sha)
        self.assertFalse((self.root/'outside.tns').exists())

    def test_duplicate_json_keys_and_copy_manifest_tampering(self):
        p=self.package/'MANIFEST.json';original=p.read_bytes();m=json.loads(original)
        bad=b'{"schema":"'+m['schema'].encode()+b'",'+original[1:];p.write_bytes(bad)
        with self.assertRaisesRegex(ValueError,'duplicate JSON key'):
            check_samples(self.package,expected_manifest_sha256=hashlib.sha256(bad).hexdigest())
        p.write_bytes(original);p=self.package/'COPYSAMPLES.txt';data=p.read_bytes();p.write_bytes(data[:-1]+b'X')
        with self.assertRaisesRegex(ValueError,'copy manifest bytes differ'):self.check()

    def test_replacement_after_validation_fails_and_keeps_foreign_file(self):
        p=self.package/self.export['manifest']['documents'][0]['export_name'];data=p.read_bytes()
        def swap(event):
            p.unlink();p.write_bytes(data)
        with self.assertRaisesRegex(ValueError,'changed'):self.check(_hook=swap)
        self.assertEqual(p.read_bytes(),data)

    def test_external_receipt_constraints_and_receipt_pin(self):
        inside=self.package/'receipt.json';inside.write_bytes(self.receipt.read_bytes())
        with self.assertRaisesRegex(ValueError,'outside sample package'):check_samples(self.package,receipt=inside)
        inside.unlink();r=copy.deepcopy(self.export);r['manifest_pin']['sha256']='0'*64
        self.receipt.write_bytes(canonical(r))
        with self.assertRaisesRegex(ValueError,'receipt manifest pin differs'):self.check()
        self.receipt.write_bytes(canonical(self.export))
        with self.assertRaisesRegex(ValueError,'exactly one'):check_samples(self.package,receipt=self.receipt,expected_manifest_sha256='0'*64)

    def test_oversized_manifest_rejected_before_content_scan(self):
        p=self.package/'MANIFEST.json'
        # Sparse host fixture: 2 MiB + 1 logical bytes, no large payload allocation.
        with p.open('r+b') as stream:stream.truncate((2 << 20)+1)
        with patch('si34_manage.digest_fd',side_effect=AssertionError('content scan entered')) as scan:
            with self.assertRaisesRegex(ValueError,'input exceeds bound'):
                check_samples(self.package,expected_manifest_sha256=self.export['manifest_pin']['sha256'])
            scan.assert_not_called()

    def test_nonfinite_json_numbers_rejected(self):
        for literal in ('NaN','Infinity','-Infinity','1e309','-1e309'):
            with self.subTest(literal=literal),self.assertRaisesRegex(ValueError,'non-finite JSON number'):
                json_object('{"value":'+literal+'}')
        self.assertEqual(json_object('{"value":1.5}'),dict(value=1.5))

    def test_cli_existing_receipt(self):
        result=subprocess.run([sys.executable,str(ROOT/'tools/si34_manage.py'),'check-samples',str(self.package),'--receipt',str(self.receipt)],capture_output=True,text=True,timeout=30)
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertEqual(json.loads(result.stdout)['document_bytes'],1878756)

if __name__=='__main__':unittest.main()
