"""Tiny host diagnostics controls; never execute zstd, gzip, snapshots, or guests."""
import base64
import errno
import hashlib
import importlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

TOOLS = Path(__file__).resolve().parents[1] / 'tools'
sys.path.insert(0, str(TOOLS))
stream = importlib.import_module('si34_snapshot_stream')


def pin(path):
    data = Path(path).read_bytes()
    return dict(bytes=len(data), sha256=hashlib.sha256(data).hexdigest())


@unittest.skipUnless(os.name == 'posix', 'real POSIX pipe and executable child required')
class SnapshotEncoderDiagnosticTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='si34-diagnostic-test-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.assertEqual(Path(stream.__file__).resolve(), TOOLS / 'si34_snapshot_stream.py')
        self.tool_pin = pin(stream.__file__)

    def record(self, result):
        self.assertEqual(pin(stream.__file__), self.tool_pin)
        # Optional explicit evidence output; ordinary unittest runs leave no files.
        evidence = os.environ.get('SI34_DIAGNOSTIC_EVIDENCE_DIR')
        if evidence:
            output = Path(evidence)
            output.mkdir(parents=True, exist_ok=True)
            record = dict(schema='si34-snapshot-diagnostic-host-control/1',
                          test=self._testMethodName, actual_tool=str(Path(stream.__file__).resolve()),
                          actual_tool_pin=self.tool_pin, codec_or_guest_executed=False,
                          source_tool_unchanged=True, **result)
            with (output / (self._testMethodName + '.json')).open('x') as target:
                json.dump(record, target, indent=2)
                target.write('\n')

    def early_exit(self, existing_report=None):
        child = self.root / 'exit7.py'
        diagnostic = b'si34 tiny child: deliberate early exit 7\n'
        child.write_text('#!' + sys.executable + '\nimport os\nos.write(2, ' +
                         repr(diagnostic) + ')\nos._exit(7)\n')
        child.chmod(0o700)
        source = self.root / 'ordinary-host-input.bin'
        source.write_bytes(b'ordinary host test input; not a snapshot\n')
        source_pin = pin(source)
        report_path = self.root / 'ENCODER-BROKEN-PIPE.json'
        if existing_report is not None:
            report_path.write_bytes(existing_report)
        fd = os.open(source, os.O_RDONLY)
        actual_popen = subprocess.Popen
        processes = []

        def exited_child(*args, **kwargs):
            proc = actual_popen(*args, **kwargs)
            processes.append(proc)
            # A real process exits before a real write to its closed pipe.
            self.assertEqual(proc.wait(timeout=3), 7)
            return proc

        block = b'X' * 65536
        try:
            with patch.object(stream.subprocess, 'Popen', side_effect=exited_child), \
                 patch.object(stream, 'inflated', return_value=iter([block])):
                with self.assertRaises(BrokenPipeError) as raised:
                    stream.encode(child, fd, source,
                                  dict(bytes=len(block), sha256=hashlib.sha256(block).hexdigest()),
                                  self.root / 'unused-encoded-output.bin', self.root)
        finally:
            os.close(fd)
            for proc in processes:
                # Own only the tiny test child, including on a failed assertion.
                if proc.poll() is None:
                    proc.kill()
                proc.wait(timeout=3)
        self.assertEqual(len(processes), 1)
        self.assertEqual(processes[0].returncode, 7)
        self.assertEqual(raised.exception.errno, errno.EPIPE)
        self.assertEqual(pin(source), source_pin)
        self.assertEqual((self.root / 'unused-encoded-output.bin').stat().st_size, 0)
        self.assertFalse((self.root / 'SNAPSHOT.json').exists())
        self.assertEqual(list(self.root.glob('.encoder-failure-*')), [])
        with self.assertRaises(OSError):
            os.fstat(fd)
        return raised.exception, diagnostic, report_path

    def test_real_early_exit_preserves_original_error_exit_code_and_stderr(self):
        error, diagnostic, report_path = self.early_exit()
        report = json.loads(report_path.read_text())
        cleanup = report['child_cleanup']
        self.assertEqual(cleanup['returncode_before_cleanup'], 7)
        self.assertEqual(cleanup['returncode_after_cleanup'], 7)
        self.assertTrue(cleanup['reaped'])
        self.assertEqual(cleanup['requested_signals'], [])
        self.assertEqual(cleanup['signal_api_returned'], [])
        self.assertFalse(cleanup['signal_delivery_proven'])
        self.assertEqual(base64.b64decode(report['stderr']['prefix_base64'], validate=True), diagnostic)
        self.assertEqual(report['stderr']['total_bytes_at_capture'], len(diagnostic))
        self.assertFalse(report['stderr']['truncated'])
        self.assertEqual(report['stderr']['complete_sha256'], hashlib.sha256(diagnostic).hexdigest())
        self.assertTrue(report['original_exception_preserved'])
        self.assertFalse(report['package_success_claimed'])
        self.record(dict(passed=True, real_child_returncode=7, original_exception=type(error).__name__,
                         original_errno=error.errno, stderr_exact=True, diagnostic_report=report,
                         child_reaped=True, owned_fd_closed=True, temporary_files_removed=True))

    def test_stderr_capture_is_truncated_at_64_kib_with_bounded_json(self):
        # Exercise the real diagnostic writer with a small file, no child/codec.
        content = bytes(range(256)) * 256 + b'uncaptured tail' * 19
        error = BrokenPipeError(errno.EPIPE, os.strerror(errno.EPIPE))
        with tempfile.TemporaryFile(dir=self.root) as errors:
            errors.write(content)
            errors.flush()
            stream.preserve_encode_broken_pipe(self.root, errors, error,
                                               dict(reaped=True, fixture_only=True))
        report_path = self.root / 'ENCODER-BROKEN-PIPE.json'
        report = json.loads(report_path.read_text())
        stderr = report['stderr']
        self.assertTrue(stderr['truncated'])
        self.assertEqual(stderr['total_bytes_at_capture'], len(content))
        self.assertEqual(stderr['captured_bytes'], 65536)
        self.assertEqual(stderr['maximum_captured_bytes'], 65536)
        self.assertEqual(base64.b64decode(stderr['prefix_base64'], validate=True), content[:65536])
        self.assertEqual(stderr['prefix_sha256'], hashlib.sha256(content[:65536]).hexdigest())
        self.assertIsNone(stderr['complete_sha256'])
        self.assertLessEqual(report_path.stat().st_size, 128 * 1024)
        self.assertEqual(list(self.root.glob('.encoder-failure-*')), [])
        self.record(dict(passed=True, helper_only_fixture=True, real_child_executed=False,
                         stderr_source_bytes=len(content), captured_bytes=stderr['captured_bytes'],
                         prefix_exact=True, complete_hash_correctly_absent=True,
                         diagnostic_json_pin=pin(report_path), diagnostic_limit_bytes=128 * 1024,
                         temporary_files_removed=True))

    def test_existing_report_is_not_overwritten_and_broken_pipe_is_not_masked(self):
        sentinel = b'previous owner report: preserve exact bytes\n'
        error, _, report_path = self.early_exit(existing_report=sentinel)
        self.assertEqual(report_path.read_bytes(), sentinel)
        notes = getattr(error, '__notes__', [])
        self.assertTrue(any('diagnostic preservation failed' in note and
                            'FileExistsError' in note for note in notes))
        self.record(dict(passed=True, real_child_returncode=7,
                         original_exception=type(error).__name__, original_errno=error.errno,
                         diagnostic_failure_notes=notes, existing_report_exactly_preserved=True,
                         existing_report_pin=pin(report_path), child_reaped=True,
                         owned_fd_closed=True, temporary_files_removed=True))


if __name__ == '__main__':
    unittest.main()
