"""Run the existing classification boundaries without native firmware or MMIO."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class BatteryPolicyTests(unittest.TestCase):
    def test_classification_boundaries(self):
        compiler = os.environ.get('CC') or shutil.which('cc')
        self.assertIsNotNone(compiler, 'host C compiler required')
        with tempfile.TemporaryDirectory(prefix='battery-policy-') as directory:
            binary = Path(directory) / 'policy'
            subprocess.run([compiler, '-std=c11', '-O2', '-Wall', '-Wextra',
                '-Werror', '-fsanitize=undefined',
                str(ROOT / 'src/power/cm24_native_battery.c'),
                str(ROOT / 'tests/cm24_power_policy.c'), '-o', str(binary)],
                check=True, capture_output=True, text=True)
            result = subprocess.run([str(binary)], check=True, capture_output=True,
                text=True, timeout=10,
                env=dict(os.environ, UBSAN_OPTIONS='halt_on_error=1:print_stacktrace=1'))
            self.assertEqual(result.stdout, '14 power admission boundary cases passed\n')


if __name__ == '__main__':
    unittest.main()
