"""Compile only the public argument gate; never link or execute a model."""
import pathlib
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
READY = ['304218376', '304218176', '304218288', '304234496', '304222208']
RESTART = ['304224808', '304222240', '304222460', '304222692', '271814772']
STOP = '304224808'
BASE = ['--model', 'cx', '--cx-mode', 'ordinary', '--snapshot-in', '/unused/parent.snp',
        '--snapshot-out', '/unused/final.snp', '--max-instructions', '12000000000',
        '--max-guest-us', '20000000', '--max-wall-seconds', '330', '--stop-on-bad',
        '--stop-on-fault', '--trace', '/unused/trace', '--summary', '/unused/summary',
        '--frame', '/unused/frame', '--trace-limit', '0', '--io-trace-limit', '10000',
        '--no-instruction-tail']
KEY = ['--key-at-us', '500000', '3', '3', '1']


def observed(addresses, stop=None, inputs=False):
    args = list(BASE)
    for address in addresses:
        args += ['--watch-pc', address]
    if stop is not None:
        args += ['--stop-pc', stop]
    if inputs:
        args += KEY
    return args


class ExactPublicObservationGate(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix='cx-public-gate-')
        cls.binaries = {}
        for name, profile in [('old', 'cx64-original'), ('new', 'cx64-watchdog-observation')]:
            source = pathlib.Path(cls.temp.name) / (name + '.cpp')
            source.write_text('#include <string>\n#include <cstring>\n#include <cstdlib>\n'
                '#include <cerrno>\n#include <sys/stat.h>\n#include "' +
                str(ROOT / 'models/profiles' / profile / 'frontend_gate.inc') +
                '"\nint main(int argc,char **argv) { (void)&pn_cx64_fresh_output; '
                'return pn_cx64_arguments(argc,argv)?0:2; }\n')
            binary = pathlib.Path(cls.temp.name) / name
            subprocess.run(['g++', '-std=c++11', '-O2', '-Wall', '-Wextra', '-Werror',
                            str(source), '-o', str(binary)], check=True, capture_output=True, timeout=30)
            cls.binaries[name] = binary

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def accepted(self, args, expected, profile='new'):
        result = subprocess.run([str(self.binaries[profile]), *args], capture_output=True, timeout=5)
        self.assertEqual(result.returncode, 0 if expected else 2, (profile, args, result.stderr))

    def test_original_gate_reproduces_exact_missing_observers(self):
        self.accepted(observed(READY, STOP, True), False, 'old')
        self.accepted(observed(RESTART), False, 'old')

    def test_existing_cold_and_ordinary_shape_preserved(self):
        cold = BASE.copy(); i = cold.index('--snapshot-in'); del cold[i:i + 2]
        cold[cold.index('--cx-mode') + 1] = 'cold'
        cold += ['--boot1', '/unused/boot1', '--flash', '/unused/media', '--entry', '0']
        for args in (BASE, BASE + KEY, cold, ['--help']):
            for profile in ('old', 'new'):
                self.accepted(args, True, profile)

    def test_only_both_complete_observation_shapes_accept(self):
        self.accepted(observed(READY, STOP, True), True)
        self.accepted(observed(RESTART), True)
        self.accepted(observed(READY, STOP, True) + ['--frame-at-us', '1500000', '--frame-dir', '/unused/frames'], True)

    def test_missing_or_extra_watch_rejected(self):
        for addresses in (READY[:4], READY + [READY[0]], [], RESTART[:4], RESTART + [RESTART[-1]]):
            with self.subTest(addresses=addresses):
                self.accepted(observed(addresses, STOP, True), False)

    def test_wrong_duplicate_and_reordered_watch_rejected(self):
        for original in (READY, RESTART):
            for index in range(5):
                changed = original.copy(); changed[index] = '304218380'
                self.accepted(observed(changed, STOP if original == READY else None, original == READY), False)
            changed = original.copy(); changed[0], changed[1] = changed[1], changed[0]
            self.accepted(observed(changed, STOP if original == READY else None, original == READY), False)
            self.accepted(observed([original[0]] * 5, STOP if original == READY else None, original == READY), False)

    def test_noncanonical_address_and_stop_rejected(self):
        for text in ('0x12221a28', '+304224808', '0304224808', '304224808x', '4294967296', ''):
            self.accepted(observed(READY, text, True), False)
        changed = READY.copy(); changed[0] = '0x12220108'
        self.accepted(observed(changed, STOP, True), False)

    def test_phase_shape_mismatch_rejected(self):
        self.accepted(observed(READY, None, True), False)
        self.accepted(observed(READY, STOP, False), False)
        self.accepted(observed(RESTART, STOP, False), False)
        self.accepted(observed(RESTART, None, True), False)
        self.accepted(observed(RESTART) + ['--touch-at-us', '1', '0.1', '0.1', '1', '1'], False)
        for option, value in (('--model', 'cm'), ('--model', 'cx-cas'), ('--cx-mode', 'cold')):
            args = observed(READY, STOP, True); args[args.index(option) + 1] = value
            self.accepted(args, False)

    def test_transfer_mixture_rejected(self):
        extras = [['--send-file', '/unused/local', '/cx-readonly.tns'],
                  ['--get-file', '/cx-readonly.tns', '/unused/local'],
                  ['--usb-protocol', 'native'], ['--usb-after-us', '1'], ['--stop-after-usb']]
        for extra in extras:
            self.accepted(observed(READY, STOP, True) + extra, False)
            self.accepted(observed(RESTART) + extra, False)

    def test_no_new_injection_or_generic_debug_option(self):
        extras = [['--redirect-pc', '1', '2'], ['--reg', '0', '1'], ['--set32', '1', '2'],
                  ['--load', '1', '/unused/file'], ['--payload', '/unused/file'],
                  ['--watch-read', '1', '4'], ['--watch-pc-limit', '100']]
        for extra in extras:
            self.accepted(observed(READY, STOP, True) + extra, False)

    def test_old_arity_and_duplicate_guards_remain(self):
        for extra in (['--stop-pc', STOP], ['--model', 'cx'], ['--watch-pc']):
            self.accepted(observed(READY, STOP, True) + extra, False)
        args = observed(READY, STOP, True); args.remove('--stop-on-fault')
        self.accepted(args, False)


if __name__ == '__main__':
    unittest.main()
