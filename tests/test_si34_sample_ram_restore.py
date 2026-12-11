"""Host evidence-restoration boundaries; no guest/model execution."""
import copy
import gzip
import hashlib
import io
import os
from pathlib import Path
import stat
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import si34_sample_ram_restore as restore


class SampleRamRestoreTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix='sample-ram-fixtures-')
        cls.root = Path(cls.temp.name)
        cls.snapshot = cls.root / 'input.snp'
        block = bytes(range(256)) * 256
        h = hashlib.sha256()
        with gzip.GzipFile(filename=str(cls.snapshot), mode='wb', mtime=0) as stream:
            header = bytearray(1032)
            struct.pack_into('<II', header, 0, 0xcafebee0, 0x504e0106)
            stream.write(header)
            stream.write(struct.pack('<8I', 0x44494e50, 1, 32, 2, 0x10000101, 2, 0x8c001cc4, 0))
            nand = bytearray(4232)
            struct.pack_into('<BBHB3xI', nand, 0, 0xec, 0xa1, 2112, 6, 65536)
            stream.write(nand)
            stream.write(struct.pack('<4I', 0x31434e50, 1, 0, 0))
            stream.write(bytes(204 + 4))
            stream.write(struct.pack('<I', restore.RAM_BYTES))
            for _ in range(0x80000 // restore.CHUNK):
                stream.write(bytes(restore.CHUNK))
            for _ in range(restore.RAM_BYTES // restore.CHUNK):
                stream.write(block)
                h.update(block)
            for _ in range(((65 << 20) - 0x80000 - restore.RAM_BYTES) // restore.CHUNK):
                stream.write(bytes(restore.CHUNK))
        cls.row = dict(snapshot=dict(path='input.snp', **restore.file_pin(cls.snapshot)),
                       target=dict(path='sample.ram.bin', bytes=restore.RAM_BYTES,
                                   sha256=h.hexdigest(), mode=0o640))
        cls.table = dict(schema='si34-passive-sample-ram-derivations/1',
                         ram_base=restore.RAM_BASE, ram_bytes=restore.RAM_BYTES,
                         structure_sizes=restore.SIZES,
                         qualified_resumable_storage_pair=False, files=[cls.row])

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def test_bounded_actual_snapshot_and_exact_restore(self):
        target = self.root / 'valid' / 'sample.ram.bin'
        result = restore.restore_one(self.snapshot, self.row, target)
        self.assertFalse(result['qualified_resumable_storage_pair'])
        self.assertEqual(restore.file_pin(target),
                         {k:self.row['target'][k] for k in ('bytes', 'sha256', 'mode')})
        with self.snapshot.open('rb') as source, target.open('rb') as comparison:
            result = restore.derive_stream(source, self.row, comparison=comparison)
        self.assertTrue(result['compared_every_byte'])
        self.assertEqual(result['snapshot_layout']['retained_read_limit_bytes'], 65536)
        self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o640)
        target.unlink()  # Only this test-created derivative; never an original.

    def test_existing_destination_and_symlinks_refused(self):
        target = self.root / 'sentinel'
        target.write_bytes(b'keep-existing')
        with self.assertRaises(ValueError):
            restore.restore_one(self.snapshot, self.row, target)
        self.assertEqual(target.read_bytes(), b'keep-existing')
        link = self.root / 'directory-link'
        link.symlink_to(self.root, target_is_directory=True)
        with self.assertRaises(OSError):
            restore.restore_one(self.snapshot, self.row, link / 'outside')
        input_link = self.root / 'snapshot-link'
        input_link.symlink_to(self.snapshot)
        with self.assertRaises(OSError):
            restore.restore_one(input_link, self.row, self.root / 'never-created')
        self.assertFalse((self.root / 'never-created').exists())

    def test_bad_identity_and_truncation_never_publish(self):
        wrong = copy.deepcopy(self.row)
        wrong['snapshot']['sha256'] = '0' * 64
        target = self.root / 'wrong-hash-target'
        with self.assertRaises(ValueError):
            restore.restore_one(self.snapshot, wrong, target)
        self.assertFalse(target.exists())
        truncated = self.root / 'truncated.snp'
        truncated.write_bytes(self.snapshot.read_bytes()[:100])
        with self.assertRaises((ValueError, EOFError)):
            restore.restore_one(truncated, self.row, self.root / 'truncated-target')
        self.assertFalse((self.root / 'truncated-target').exists())
        self.assertFalse(list(self.root.rglob('.sample-ram-*')))

    def test_recipe_bounds_and_paths(self):
        self.assertEqual(restore.validate_table(self.table), [self.row])
        bad = [
            ('path', '../outside'), ('path', '/absolute'), ('path', 'a//b'),
            ('mode', 0o4755), ('mode', True), ('bytes', 1), ('sha256', 'g' * 64)]
        for key, value in bad:
            table = copy.deepcopy(self.table)
            table['files'][0]['target'][key] = value
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                restore.validate_table(table)
        table = copy.deepcopy(self.table)
        table['files'].append(copy.deepcopy(table['files'][0]))
        with self.assertRaises(ValueError):
            restore.validate_table(table)
        table = copy.deepcopy(self.table)
        table['qualified_resumable_storage_pair'] = True
        with self.assertRaises(ValueError):
            restore.validate_table(table)


if __name__ == '__main__':
    unittest.main()
