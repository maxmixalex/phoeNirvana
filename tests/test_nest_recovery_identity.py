"""Native recovery source-generation guard; explicit synthetic filesystem."""
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


def resident_policy(source):
    """Select complete product definitions, without rewriting their bodies."""
    names = ('static int nest_journal_adopt_to(',
             'static int nest_restart_allowed(',
             'int pnnest_stock31_transaction(')
    definitions = []
    for name in names:
        start = source.index(name)
        opening = source.index('{', start)
        depth = 1
        end = opening + 1
        while depth:
            depth += (source[end] == '{') - (source[end] == '}')
            end += 1
        definitions.append(source[start:end])
    return '\n'.join(definitions) + '\n'


class NativeRecoveryIdentity(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory(prefix='nest-recovery-identity-')
        cls.directory = Path(cls.tmp.name)
        (cls.directory / 'nest_recovery_identity_under_test.inc').write_text(
            resident_policy((ROOT / 'src/resident/resident31.c').read_text()))
        cls.exe = cls.directory / 'test'
        legacy = ROOT / 'legacy/CM24/source/boot/compressed'
        result = subprocess.run(['cc', '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror',
            '-DZ7_SFX', '-ffunction-sections', '-fdata-sections', '-Wl,--gc-sections',
            '-I' + str(cls.directory), '-I' + str(ROOT / 'src/nest'), '-I' + str(legacy),
            str(ROOT / 'tests/model/nest_recovery_identity.c'),
            str(ROOT / 'src/nest/pn_nest_stock31.c'),
            str(ROOT / 'src/nest/pn_nest_journal31.c'),
            str(ROOT / 'src/nest/pn_nest_path.c'),
            str(legacy / 'vendor/7zip/Sha256.c'), '-o', str(cls.exe)],
            capture_output=True, text=True)
        if result.returncode:
            raise AssertionError(result.stdout + result.stderr)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_original_move_and_uncertain_recovery(self):
        for case in ('ordinary-move', 'same-source-after-restart',
                     'identical-replacement', 'repeated-consent',
                     'missing-target-phase1', 'missing-target-phase2',
                     'identical-replacement-tree', 'source-absent-cleanup',
                     'source-absent-second-interruption', 'early-phase-no-cleanup'):
            with self.subTest(case=case):
                result = subprocess.run([str(self.exe), case], capture_output=True,
                                        text=True, timeout=10)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual(result.stdout, 'ok\n')


if __name__ == '__main__':
    unittest.main()
