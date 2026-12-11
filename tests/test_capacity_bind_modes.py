"""Exercise the original and fixed Nest pre-entry write boundaries separately."""
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class CapacityBindingModes(unittest.TestCase):
    def run_mode(self, nest):
        with tempfile.TemporaryDirectory() as temporary:
            executable = Path(temporary) / 'binding'
            command = ['cc', '-std=c11', '-Wall', '-Wextra', '-Werror', '-O1',
                       '-fsanitize=address,undefined', '-fno-sanitize-recover=all']
            if nest:
                command.append('-DPN_LAUNCH_NEST')
            command += [str(ROOT / 'tests/test_capacity_bind.c'),
                        str(ROOT / 'src/boot_storage/pn_capacity_bind.c'),
                        '-o', str(executable)]
            subprocess.run(command, check=True)
            result = subprocess.run([str(executable)], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_original_extent_and_exact_write_set(self):
        self.run_mode(False)

    def test_nest_owned_banks_and_exact_write_set(self):
        self.run_mode(True)


if __name__ == '__main__':
    unittest.main()
