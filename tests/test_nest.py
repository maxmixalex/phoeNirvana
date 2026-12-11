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


if __name__ == '__main__':
    unittest.main()
