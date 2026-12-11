"""Evidence deltas must preserve exact bytes and reject identity/corruption."""
import gzip
import hashlib
import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location('file_delta', Path(__file__).parents[1] / 'tools/si34_file_delta.py')
delta = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(delta)


class FileDeltaTests(unittest.TestCase):
    def test_identical_growth_truncation_and_empty_files(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            data = b''.join(hashlib.sha256(str(i).encode()).digest() for i in range(7000))
            base = root / 'base'
            base.write_bytes(data)
            cases = {'identical': data, 'shorter': data[:65545], 'empty': b''}
            grown = bytearray(data + b'added bytes' * 300)
            grown[17] ^= 1
            grown[65536 + 64] ^= 2
            cases['grown'] = bytes(grown)
            for name, content in cases.items():
                target, encoded, restored = (root / (name + suffix) for suffix in ('.input', '.delta', '.restored'))
                target.write_bytes(content)
                report = delta.pack(base, target, encoded)
                self.assertTrue(report['compared_every_decoded_byte_to_source_target'])
                self.assertEqual(delta.verify(base, encoded)['target'], delta.pin(target))
                delta.restore(base, encoded, restored)
                self.assertEqual(restored.read_bytes(), content)
                if name in ('identical', 'shorter', 'empty'):
                    self.assertEqual(report['changed_blocks'], 0)
            empty = root / 'empty-base'
            empty.write_bytes(b'')
            delta.pack(empty, base, root / 'from-empty.delta')
            delta.restore(empty, root / 'from-empty.delta', root / 'from-empty.restored')
            self.assertEqual((root / 'from-empty.restored').read_bytes(), data)
            self.assertEqual(base.read_bytes(), data)

    def test_wrong_base_corruption_and_existing_destination(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            base, target, encoded = (root / name for name in ('base', 'target', 'delta'))
            base.write_bytes(b'a' * 100000)
            target.write_bytes(b'b' * 140000)
            delta.pack(base, target, encoded)
            wrong = root / 'wrong-base'
            wrong.write_bytes(b'x' * 100000)
            destination = root / 'restored'
            with self.assertRaisesRegex(ValueError, 'wrong base identity'):
                delta.restore(wrong, encoded, destination)
            self.assertFalse(destination.exists())
            broken = bytearray(encoded.read_bytes())
            broken[-8] ^= 1
            corrupt = root / 'corrupt'
            corrupt.write_bytes(broken)
            with self.assertRaises((ValueError, OSError, EOFError)):
                delta.restore(base, corrupt, destination)
            self.assertFalse(destination.exists())
            destination.write_bytes(b'existing evidence')
            with self.assertRaisesRegex(ValueError, 'output already exists'):
                delta.restore(base, encoded, destination)
            self.assertEqual(destination.read_bytes(), b'existing evidence')
            self.assertFalse(list(root.glob('.file-delta-*')))

    def test_out_of_order_records_are_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            base, target, encoded = (root / name for name in ('base', 'target', 'delta'))
            base.write_bytes(b'a' * (2 * delta.BLOCK))
            target.write_bytes(b'b' * (2 * delta.BLOCK))
            delta.pack(base, target, encoded)
            decoded = bytearray(gzip.decompress(encoded.read_bytes()))
            second = len(delta.MAGIC) + delta.HEADER.size + delta.RECORD.size + delta.BLOCK
            decoded[second:second + 4] = b'\x00' * 4
            malformed = root / 'malformed'
            malformed.write_bytes(gzip.compress(decoded, mtime=0))
            with self.assertRaisesRegex(ValueError, 'record order or index'):
                delta.verify(base, malformed)

    def test_changed_encoding_cannot_receive_a_verification_receipt(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            base, target, encoded = (root / name for name in ('base', 'target', 'delta'))
            base.write_bytes(b'a' * 1000)
            target.write_bytes(b'b' * 1100)
            delta.pack(base, target, encoded)
            original_decoder = delta.decoded

            def change_encoding_after_decode(*args):
                yield from original_decoder(*args)
                changed = bytearray(encoded.read_bytes())
                changed[4] ^= 1  # gzip MTIME changes without changing decoded content
                encoded.write_bytes(changed)

            with patch.object(delta, 'decoded', change_encoding_after_decode):
                with self.assertRaisesRegex(ValueError, 'delta changed during verification'):
                    delta.verify(base, encoded)


if __name__ == '__main__':
    unittest.main()
