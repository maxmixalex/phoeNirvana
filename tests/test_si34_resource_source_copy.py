"""Historical ARM resource proof sources remain checked after a code copy."""
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'host'))
from phoeplatform import storage


class SourceCopyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.old = self.root / 'original/tools/verifier.py'
        self.new = self.root / 'copy/tools/verifier.py'
        for p in (self.old, self.new):
            p.parent.mkdir(parents=True)
            p.write_text('from pathlib import Path\nORIGIN = str(Path(__file__).resolve())\n')
        self.record = storage.pin(self.old)

    def test_exact_copy_preserves_original_pin_and_load_context(self):
        before = json.dumps(self.record, sort_keys=True)
        with patch.object(storage, 'ROOT', self.root / 'copy'):
            found = storage.source_from_proof([self.record], 'tools/verifier.py')
        self.assertEqual(found, self.record)
        module = storage.proven_source_module(found, self.new)
        self.assertEqual(module.ORIGIN, str(self.old))
        self.assertEqual(json.dumps(self.record, sort_keys=True), before)

    def test_changed_copy_rejected(self):
        self.new.write_text(self.new.read_text() + '# altered\n')
        with self.assertRaisesRegex(ValueError, 'source and local copy differ'):
            storage.verified_source_copy(self.record, self.new)

    def test_changed_original_rejected(self):
        self.old.write_text(self.old.read_text() + '# altered\n')
        with self.assertRaisesRegex(ValueError, 'storage input changed'):
            storage.verified_source_copy(self.record, self.new)

    def test_missing_original_rejected(self):
        self.old.unlink()
        with self.assertRaisesRegex(ValueError, 'regular unmapped'):
            storage.verified_source_copy(self.record, self.new)

    def test_duplicate_or_wrong_role_rejected(self):
        with patch.object(storage, 'ROOT', self.root / 'copy'):
            for rows in ([], [self.record, self.record]):
                with self.assertRaisesRegex(ValueError, 'unique historical'):
                    storage.source_from_proof(rows, 'tools/verifier.py')
            with self.assertRaisesRegex(ValueError, 'unique historical'):
                storage.source_from_proof([self.record], 'other/verifier.py')

    def test_symlink_copy_rejected(self):
        self.new.unlink()
        self.new.symlink_to(self.old)
        with self.assertRaisesRegex(ValueError, 'regular unmapped'):
            storage.verified_source_copy(self.record, self.new)


if __name__ == '__main__':
    unittest.main()
