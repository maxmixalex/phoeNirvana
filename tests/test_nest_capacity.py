"""Host policy boundaries only; no firmware, physical or native API claim."""
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]

class CapacityPolicy(unittest.TestCase):
    def test_native_result_validation_and_budget(self):
        compiler = shutil.which('cc')
        if compiler is None:
            self.skipTest('host C compiler unavailable')
        with tempfile.TemporaryDirectory() as temporary:
            binary = Path(temporary) / 'capacity'
            subprocess.run([compiler, '-std=c11', '-O2', '-Wall', '-Wextra',
                            '-Werror', '-fsanitize=undefined', '-fno-sanitize-recover=all',
                            str(ROOT/'tests/nest_capacity.c'),
                            str(ROOT/'src/nest/pn_nest_capacity.c'), '-o', str(binary)], check=True)
            result = json.loads(subprocess.check_output([str(binary)], text=True))
            self.assertTrue(result['passed'])
            self.assertGreaterEqual(result['cases'], 70)

if __name__ == '__main__':
    unittest.main()
