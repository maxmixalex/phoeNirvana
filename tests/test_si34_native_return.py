"""Check return ordering and refusal of every failed shutdown stage."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class NativeReturnTests(unittest.TestCase):
    def test_no_restart_or_io_retry_after_shutdown_failure(self):
        compiler = os.environ.get('CC') or shutil.which('cc')
        self.assertIsNotNone(compiler, 'host C compiler required')
        with tempfile.TemporaryDirectory(prefix='si34-return-') as directory:
            binary = Path(directory) / 'test'
            subprocess.run([compiler, '-std=c11', '-O1', '-g', '-Wall', '-Wextra', '-Werror',
                '-pedantic', '-fsanitize=address,undefined', '-fno-omit-frame-pointer',
                '-I' + str(ROOT / 'src/lifecycle'), str(ROOT / 'src/lifecycle/native_return.c'),
                str(ROOT / 'tests/model/si34_native_return.c'), '-o', str(binary)],
                check=True, text=True, capture_output=True)
            result = subprocess.run([str(binary)], capture_output=True, text=True, timeout=20,
                env=dict(os.environ, ASAN_OPTIONS='detect_leaks=0:abort_on_error=1',
                         UBSAN_OPTIONS='halt_on_error=1:print_stacktrace=1'))
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            report = json.loads(result.stdout)
            self.assertEqual(report['status'], 'PASS')
            self.assertGreaterEqual(report['cases'], 20)
            self.assertFalse(report['native_OS_executed'])


if __name__ == '__main__':
    unittest.main()
