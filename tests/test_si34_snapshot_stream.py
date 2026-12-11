"""Real zstd/legacy restore controls; no model or firmware execution."""
import gzip
import hashlib
import importlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
snapshot = importlib.import_module('si34_snapshot_delta')
stream = importlib.import_module('si34_snapshot_stream')


def compressed(data):
    c = zlib.compressobj(6, zlib.DEFLATED, 31)
    return c.compress(data) + c.flush()


@unittest.skipUnless(hasattr(os, 'memfd_create') and shutil.which('zstd'), 'Linux memfd and zstd required')
class StreamingSnapshotTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.data = b''.join(hashlib.sha256(str(i).encode()).digest() for i in range(5000))
        self.base = self.root / 'base.snp'
        self.base.write_bytes(compressed(self.data))
        self.target = self.root / 'target.snp'

    def test_real_stream_packages_restore_with_unmodified_legacy_reader(self):
        cases = {'identical': self.data, 'shorter': self.data[:65547],
                 'changed-grown': self.data[:17] + b'XYZ' + self.data[20:] + b'new' * 1000}
        for name, data in cases.items():
            with self.subTest(name=name):
                self.target.write_bytes(compressed(data))
                package, restored = self.root / name, self.root / (name + '.restored')
                report = snapshot.pack(self.base, self.target, package, streaming_memfd=True)
                self.assertEqual(report['schema'], 'si34-exact-gzip-snapshot-delta/1')
                self.assertTrue(report['compared_all_target_bytes'])
                self.assertEqual(report['host_storage_strategy']['full_snapshot_temporary_disk_bytes'], 0)
                self.assertEqual(report['host_storage_strategy']['single_sealed_base_memfd_bytes'], len(self.data))
                self.assertEqual({p.name for p in package.iterdir()}, {'snapshot.raw.zst', 'SNAPSHOT.json'})
                snapshot.restore(self.base, package, restored)
                self.assertEqual(restored.read_bytes(), self.target.read_bytes())
                self.assertEqual(gzip.decompress(restored.read_bytes()), data)
        self.assertEqual(self.base.read_bytes(), compressed(self.data))

    def test_default_pack_unchanged_and_unsupported_codec_rejected_before_output(self):
        self.target.write_bytes(compressed(self.data + b'end'))
        report = snapshot.pack(self.base, self.target, self.root / 'old-default')
        self.assertNotIn('host_storage_strategy', report)
        out = self.root / 'not-created'
        with self.assertRaisesRegex(ValueError, 'only zstd'):
            snapshot.pack(self.base, self.target, out, codec='pnfd', streaming_memfd=True)
        self.assertFalse(out.exists())

    def test_noncanonical_gzip_header_cannot_receive_success_manifest(self):
        data = bytearray(compressed(self.data))
        data[4] = 1
        self.target.write_bytes(data)
        out = self.root / 'noncanonical'
        with self.assertRaisesRegex(ValueError, 'gzip bytes'):
            snapshot.pack(self.base, self.target, out, streaming_memfd=True)
        self.assertFalse((out / 'SNAPSHOT.json').exists())

    def test_truncated_source_and_size_bound_release_memfd(self):
        self.target.write_bytes(compressed(self.data))
        count = len(list(Path('/proc/self/fd').iterdir()))
        self.base.write_bytes(self.base.read_bytes()[:-3])
        with self.assertRaises((OSError, EOFError)):
            snapshot.pack(self.base, self.target, self.root / 'truncated', streaming_memfd=True)
        self.assertEqual(len(list(Path('/proc/self/fd').iterdir())), count)
        self.base.write_bytes(compressed(self.data))
        with patch.object(stream, 'LIMIT', 100):
            with self.assertRaisesRegex(ValueError, 'size bound'):
                snapshot.pack(self.base, self.target, self.root / 'oversize', streaming_memfd=True)
        self.assertEqual(len(list(Path('/proc/self/fd').iterdir())), count)

    def test_source_change_during_encoding_cannot_publish_manifest(self):
        self.target.write_bytes(compressed(self.data))
        original = stream.encode
        def changed(*args):
            result = original(*args)
            altered = bytearray(self.target.read_bytes()); altered[4] ^= 1
            self.target.write_bytes(altered)
            return result
        out = self.root / 'changed'
        with patch.object(stream, 'encode', side_effect=changed):
            with self.assertRaises(ValueError):
                snapshot.pack(self.base, self.target, out, streaming_memfd=True)
        self.assertFalse((out / 'SNAPSHOT.json').exists())

    def test_corrupted_delta_rejected_and_sources_kept(self):
        self.target.write_bytes(compressed(self.data + b'new'))
        expected = (self.base.read_bytes(), self.target.read_bytes())
        original = stream.encode
        def corrupt(*args):
            result = original(*args)
            delta = args[4]
            blob = bytearray(delta.read_bytes()); blob[0] ^= 1; delta.write_bytes(blob)
            return result
        out = self.root / 'corrupt'
        with patch.object(stream, 'encode', side_effect=corrupt):
            with self.assertRaises(ValueError):
                snapshot.pack(self.base, self.target, out, streaming_memfd=True)
        self.assertEqual(expected, (self.base.read_bytes(), self.target.read_bytes()))
        self.assertFalse((out / 'SNAPSHOT.json').exists())

    def test_existing_output_and_symlink_source_zero_overwrite(self):
        self.target.write_bytes(compressed(self.data))
        out = self.root / 'existing'; out.mkdir(); sentinel = out / 'owner'; sentinel.write_bytes(b'owner')
        with self.assertRaises(FileExistsError):
            snapshot.pack(self.base, self.target, out, streaming_memfd=True)
        self.assertEqual(sentinel.read_bytes(), b'owner')
        link = self.root / 'link.snp'; link.symlink_to(self.base)
        with self.assertRaisesRegex(ValueError, 'symlink'):
            snapshot.pack(link, self.target, self.root / 'linked', streaming_memfd=True)
        self.assertFalse((self.root / 'linked').exists())

    def test_exception_during_decode_reaps_child_and_closes_pipe(self):
        proc = Mock(pid=99999999)
        proc.poll.return_value = None
        def waited(timeout=None):
            proc.poll.return_value = -15
            return -15
        proc.wait.side_effect = waited
        with patch.object(stream.subprocess, 'Popen', return_value=proc), \
             patch.object(stream, 'compare_gzip', side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                stream.decode_compare(Path('/unused'), 123, self.root/'delta', self.target, self.root)
        proc.terminate.assert_called_once()
        proc.wait.assert_called_once_with(timeout=3)
        proc.stdout.close.assert_called_once()

    def test_encoder_interrupt_not_masked_by_broken_cleanup_pipe(self):
        self.target.write_bytes(compressed(self.data))
        proc = Mock(pid=99999999)
        proc.poll.return_value = None
        proc.stdin.write.side_effect = KeyboardInterrupt
        proc.stdin.close.side_effect = BrokenPipeError
        with patch.object(stream.subprocess, 'Popen', return_value=proc):
            with self.assertRaises(KeyboardInterrupt):
                stream.encode(Path('/unused'), 123, self.target, {'bytes': len(self.data)},
                              self.root/'delta', self.root)
        proc.terminate.assert_called_once()
        proc.wait.assert_called_once_with(timeout=3)
        proc.stdin.close.assert_called_once()

    def test_actual_base_seals_reject_write_and_resize_before_encoder(self):
        self.target.write_bytes(compressed(self.data))
        original = stream.encode
        def sealed(*args):
            fd = args[1]
            self.assertEqual(stream.fcntl.fcntl(fd, stream.F_GET_SEALS) & stream.BASE_SEALS,
                             stream.BASE_SEALS)
            with self.assertRaises(PermissionError):
                os.write(fd, b'bad')
            with self.assertRaises(PermissionError):
                os.ftruncate(fd, 0)
            return original(*args)
        with patch.object(stream, 'encode', side_effect=sealed):
            snapshot.pack(self.base, self.target, self.root/'sealed', streaming_memfd=True)

    def test_process_termination_timeout_escalates_and_reaps(self):
        proc = Mock(); proc.poll.return_value = None
        proc.wait.side_effect = [subprocess.TimeoutExpired('fake', 3), -9]
        stream.stop_process(proc)
        proc.terminate.assert_called_once(); proc.kill.assert_called_once()
        self.assertEqual(proc.wait.call_count, 2)


if __name__ == '__main__':
    unittest.main()
