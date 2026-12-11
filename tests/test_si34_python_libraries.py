"""Exact original library configuration and historical profile boundaries."""
import copy
import os
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'tools'))
from lean import python_library_profiles as r


@unittest.skipUnless(os.environ.get('PHOE_RESOURCE_SOURCE'), 'requires pinned original PNRS')
class PythonLibraries(unittest.TestCase):
    def setUp(self):
        self.source = Path(os.environ['PHOE_RESOURCE_SOURCE'])
        self.raw = r.source_payload(r.regular_bytes(self.source))

    def test_original_libraries_and_exact_new_accounting(self):
        old = r.profile_contract(self.raw, 'Standard')
        new = r.profile_contract(self.raw, 'Standard', python_libraries=True)
        self.assertEqual(r.digest(r.canonical(old)), '3c650f3c8f75700a9e955ce4403e3874ff07dbc9f75c427baf488db08cb3888a')
        self.assertEqual(new['schema'], r.PYTHON_SCHEMA)
        self.assertEqual(new['base_resource_contract_sha256'], r.digest(r.canonical(old)))
        self.assertEqual(new['files'][:2], old['files'])
        self.assertEqual(len(new['files']), 7)
        self.assertEqual(new['python_libraries']['installed_document_bytes'], 33676)
        self.assertEqual(new['measurements']['selected_resource_logical_bytes'], 5860814)
        self.assertFalse(new['python_libraries']['ordinary_import_qualified'])
        self.assertEqual([x['target'] for x in new['files'][2:]], ['A:/documents/PyLib/'+n for n in r.PYTHON_LIBRARIES])

    def test_build_verify_and_all_seven_import_inputs(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)/'profile'
            r.build(self.source, root, 'Standard', sample_policy='retain', python_libraries=True)
            record = r.verify(root/'PROFILE.json')
            specs = r.import_specs(root/'PROFILE.json')
            self.assertEqual(len(specs), 7)
            for x in specs:
                self.assertEqual(r.identity(x['path'].read_bytes()), {k:x[k] for k in ('bytes','sha256')})
            p = root/'ti_system.tns'; data = p.read_bytes(); p.write_bytes(data[:-1]+bytes([data[-1]^1]))
            with self.assertRaisesRegex(ValueError, 'payload changed'):
                r.import_specs(root/'PROFILE.json')
            p.write_bytes(data)
            record['python_libraries']['ordinary_import_qualified'] = True
            (root/'PROFILE.json').write_bytes(r.canonical(record))
            with self.assertRaisesRegex(ValueError, 'source-derived'):
                r.verify(root/'PROFILE.json')

    def test_v4_does_not_implicitly_admit_other_bases(self):
        for profile, policy in [('Full','retain'), ('Compact','retain'), ('Standard','experimental-empty-copy-list')]:
            with self.subTest(profile=profile, policy=policy), self.assertRaisesRegex(ValueError, 'explicit Standard retain'):
                r.profile_data(self.raw, profile, policy, python_libraries=True)

    def test_all_source_library_hashes_required(self):
        members = r.validated_members(self.raw)
        import io, zipfile
        data = io.BytesIO()
        with zipfile.ZipFile(data, 'w') as out:
            for info, body in r.read_members(members['resources.zip']):
                if info.filename.endswith('ti_system.tns'): body = body[:-1]+bytes([body[-1]^1])
                out.writestr(info, body)
        members['resources.zip'] = data.getvalue()
        with self.assertRaisesRegex(ValueError, 'library identity'):
            r.python_library_data(members)


if __name__ == '__main__': unittest.main()
