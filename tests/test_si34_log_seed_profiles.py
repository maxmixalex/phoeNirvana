"""Resource selection for a fresh seed; no native filesystem or guest execution."""
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/'tools'), str(ROOT/'host')]
from lean import python_library_profiles as profiles
from si34_log_seed import resources


@unittest.skipUnless(os.environ.get('PHOE_RESOURCE_SOURCE'), 'requires pinned original PNRS')
class SeedResourceProfiles(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.temporary.cleanup)
        root = Path(cls.temporary.name)
        source = Path(os.environ['PHOE_RESOURCE_SOURCE'])
        cls.library = root/'library'
        cls.legacy = root/'legacy'
        profiles.build(source, cls.library, 'Standard', sample_policy='retain', python_libraries=True)
        profiles.build(source, cls.legacy, 'Standard', sample_policy='retain')

    def test_new_profile_checks_all_seven_files_including_exact_libraries(self):
        actual = resources(self.library/'PROFILE.json')
        self.assertEqual(len(actual), 7)
        self.assertEqual(actual[2:], [
            dict(path='A:\\documents\\PyLib\\'+name, bytes=size, sha256=sha)
            for name, (size, sha) in profiles.PYTHON_LIBRARIES.items()])
        self.assertEqual(sum(row['bytes'] for row in actual), 5860814)

    def test_historical_retain_still_has_its_original_two_files(self):
        actual = resources(self.legacy/'PROFILE.json')
        self.assertEqual(actual, resources(self.library/'PROFILE.json')[:2])

    def test_unknown_and_downgraded_schema_do_not_admit_library_profile(self):
        path = self.library/'PROFILE.json'
        original = path.read_bytes()
        try:
            for schema in ('unknown-profile', profiles.SCHEMA):
                with self.subTest(schema=schema):
                    changed = json.loads(original)
                    changed['schema'] = schema
                    path.write_bytes(profiles.canonical(changed))
                    before = path.read_bytes()
                    with self.assertRaises(ValueError):
                        resources(path)
                    self.assertEqual(path.read_bytes(), before)
        finally:
            path.write_bytes(original)

    def test_same_size_library_corruption_is_rejected_without_repairing_input(self):
        path = self.library/'ti_system.tns'
        original = path.read_bytes()
        changed = original[:-1]+bytes([original[-1] ^ 1])
        try:
            path.write_bytes(changed)
            with self.assertRaisesRegex(ValueError, 'profile payload changed: ti_system.tns'):
                resources(self.library/'PROFILE.json')
            self.assertEqual(path.read_bytes(), changed)
        finally:
            path.write_bytes(original)


if __name__ == '__main__':
    unittest.main()
