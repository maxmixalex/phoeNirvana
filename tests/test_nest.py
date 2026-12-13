"""Allocation-free Nest engine and independent volatile/durable fault oracle."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class NestTests(unittest.TestCase):
    def test_power_failures_identity_paths_and_lifecycle(self):
        compiler = os.environ.get('CC') or shutil.which('cc')
        self.assertIsNotNone(compiler, 'host C compiler required')
        sources = [ROOT / name for name in (
            'src/nest/pn_nest.c', 'src/nest/pn_nest_path.c', 'src/nest/pn_nest_lifecycle.c',
            'src/lifecycle/native_return.c', 'tests/model/nest_faults.c')]
        with tempfile.TemporaryDirectory(prefix='nest-faults-') as directory:
            binary = Path(directory) / 'test'
            subprocess.run([compiler, '-std=c11', '-O1', '-g', '-Wall', '-Wextra',
                '-Werror', '-pedantic', '-fsanitize=address,undefined',
                '-fno-omit-frame-pointer', '-I' + str(ROOT / 'src/nest'),
                *map(str, sources), '-o', str(binary)],
                check=True, text=True, capture_output=True)
            result = subprocess.run([str(binary)], text=True, capture_output=True,
                timeout=60, env=dict(os.environ,
                    ASAN_OPTIONS='detect_leaks=0:abort_on_error=1',
                    UBSAN_OPTIONS='halt_on_error=1:print_stacktrace=1'))
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            report = json.loads(result.stdout)
            self.assertEqual(report['status'], 'PASS')
            self.assertGreaterEqual(report['cases'], 29)
            self.assertGreaterEqual(report['fault_cuts'], 730)
            self.assertLessEqual(report['context_bytes'], 1600)
            self.assertEqual(report['buffer_bytes'], 1024)
            self.assertTrue(report['negative_control_detected'])
            self.assertFalse(report['native_OS_executed'])
            expected = hashlib.sha256(bytes((i * 37 + (i >> 8)) & 255
                                            for i in range(77))).hexdigest()
            self.assertEqual(report['sha256_77_bytes'], expected)


    def test_bounded_tree_preflight_and_inventory(self):
        compiler = os.environ.get('CC') or shutil.which('cc')
        self.assertIsNotNone(compiler)
        with tempfile.TemporaryDirectory(prefix='nest-tree-') as directory:
            binary = Path(directory) / 'tree'
            sources = ('src/nest/pn_nest_tree.c', 'src/nest/pn_nest_path.c', 'tests/model/nest_tree.c')
            subprocess.run([compiler, '-std=c11', '-O1', '-g', '-Wall', '-Wextra',
                '-Werror', '-pedantic', '-fsanitize=address,undefined',
                '-I' + str(ROOT / 'src/nest'), *(str(ROOT / p) for p in sources),
                '-o', str(binary)], check=True, capture_output=True, text=True)
            result = subprocess.run([str(binary)], check=True, capture_output=True, text=True,
                env=dict(os.environ, ASAN_OPTIONS='detect_leaks=0:abort_on_error=1'))
            report = json.loads(result.stdout)
            self.assertTrue(report['passed'])
            self.assertEqual(report['preflight_mutations'], 0)
            self.assertLessEqual(report['tree_context_bytes'], 640)


    def test_baseline_and_nest_context_contracts(self):
        import importlib.util
        path = ROOT / 'legacy/CM24/source/boot/tools/build_compressed_launcher.py'
        spec = importlib.util.spec_from_file_location('nest_layout_test', path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        self.assertEqual(module.read_layout()['PN_BOOT_CONTEXT_BYTES'], 0x4e0)
        self.assertEqual(module.read_layout(nest=True)['PN_BOOT_CONTEXT_BYTES'], 0x700)
        with self.assertRaises(ValueError):
            module.read_layout(nest=1)
        compiler = os.environ.get('CC') or shutil.which('cc')
        self.assertIsNotNone(compiler)
        source = '#include "pn_sram_layout.h"\n' + \
            '_Static_assert(PN_BOOT_CONTEXT_BYTES==EXPECTED, "context ABI");\n' + \
            '_Static_assert(PN_BOOT_CONTEXT_SRAM+PN_BOOT_CONTEXT_BYTES<=PN_BOOT_RECORD, "overlap");\n'
        for nest, expected in ((False, '0x4e0'), (True, '0x700')):
            command = [compiler, '-std=c11', '-fsyntax-only', '-x', 'c',
                       '-I' + str(ROOT / 'legacy/CM24/source/boot/include'),
                       '-DEXPECTED=' + expected]
            if nest:
                command.append('-DPN_LAUNCH_NEST')
            subprocess.run(command + ['-'], input=source, text=True,
                           check=True, capture_output=True)


    def test_native_adapters_and_handoff_bounds(self):
        compiler = os.environ.get('CC') or shutil.which('cc')
        self.assertIsNotNone(compiler)
        sources = [ROOT / name for name in (
            'src/nest/pn_nest_path.c', 'src/nest/pn_nest_handoff.c',
            'src/nest/pn_nest_rel31.c', 'src/nest/pn_nest_cm24.c',
            'src/save_service/cm24_file_io.c', 'tests/model/nest_native_components.c')]
        with tempfile.TemporaryDirectory(prefix='nest-native-') as directory:
            binary = Path(directory) / 'test'
            includes = [ROOT / name for name in ('src/nest', 'src/virtual_disk',
                                                 'legacy/CM24/source/boot/include')]
            subprocess.run([compiler, '-std=c11', '-O1', '-g', '-Wall', '-Wextra',
                '-Werror', '-pedantic', '-fsanitize=address,undefined',
                '-fno-omit-frame-pointer', '-DPN_LAUNCH_NEST', *('-I' + str(p) for p in includes),
                *map(str, sources), '-o', str(binary)],
                check=True, text=True, capture_output=True)
            result = subprocess.run([str(binary)], text=True, capture_output=True,
                timeout=30, env=dict(os.environ,
                    ASAN_OPTIONS='detect_leaks=0:abort_on_error=1',
                    UBSAN_OPTIONS='halt_on_error=1:print_stacktrace=1'))
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            report = json.loads(result.stdout)
            self.assertEqual(report['status'], 'PASS')
            self.assertEqual(report['source_deletes'], 0)
            self.assertEqual(report['handoff_corruption_offsets'], 544)
            self.assertFalse(report['native_OS_executed'])

    def test_native_return_pending_control_flow(self):
        """Compile the real callers; only OS/transfer boundaries are host fakes."""
        compiler = os.environ.get('CC') or shutil.which('cc')
        self.assertIsNotNone(compiler)
        source = (ROOT / 'src/nest/pn_nest_native_cm24.c').read_text()
        # Copy complete, unchanged definitions, not a second implementation of
        # their branches. ARM-only callers outside these ranges are not run.
        ranges = (
            ('__attribute__((noinline)) static int soft_result(',
             'static int guest_native_path('),
            ('static void append(', '/* Exact original logger initialization'),
            ('static int confirm_return_without_transfer(',
             'static void retry_queue_setup('),
            ('static int paused_transfer(',
             '__attribute__((used,section(".text.pnnest_native_entry")))'),
        )
        definitions = []
        for start, end in ranges:
            begin = source.index(start)
            finish = source.index(end, begin)
            line = source.count('\n', 0, begin) + 1
            definitions.append('#line %d "src/nest/pn_nest_native_cm24.c"\n%s' %
                               (line, source[begin:finish]))
        with tempfile.TemporaryDirectory(prefix='nest-return-flow-') as directory:
            temporary = Path(directory)
            (temporary / 'nest_return_flow_under_test.inc').write_text(
                '\n'.join(definitions))
            binary = temporary / 'test'
            includes = (temporary, ROOT / 'src/nest', ROOT / 'src/save_service')
            built = subprocess.run([compiler, '-std=c11', '-O1', '-Wall', '-Wextra',
                '-Werror', '-pedantic', '-ffunction-sections', '-fdata-sections',
                '-Wl,--gc-sections', *('-I' + str(p) for p in includes),
                str(ROOT / 'tests/model/nest_return_flow.c'),
                str(ROOT / 'src/nest/pn_nest_cm24.c'), '-o', str(binary)],
                text=True, capture_output=True, timeout=30)
            self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
            result = subprocess.run([str(binary)], text=True, capture_output=True,
                                    timeout=10)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            report = json.loads(result.stdout)
            self.assertEqual(report['status'], 'PASS')
            self.assertTrue(report['cancel_keeps_pending'])
            self.assertTrue(report['retry_result_propagated'])
            self.assertTrue(report['dialogs_after_storage_release'])
            self.assertFalse(report['native_OS_executed'])
            self.assertFalse(report['durable_recovery_qualified'])


if __name__ == '__main__':
    unittest.main()
