"""Run the ordinary C workload and allocation-failure cleanup on host libc."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import build_si34_app_probe as probe


@unittest.skipUnless(shutil.which('gcc'), 'host GCC is required')
class AppProbeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def compile(self, failure=0):
        executable = self.root / ('probe-' + str(failure))
        subprocess.run(['gcc', '-std=c11', '-O1', '-Wall', '-Wextra', '-Werror',
                        '-fsanitize=undefined', '-fno-sanitize-recover=all',
                        '-DPN_PROBE_TEST_FAIL_ALLOC_AT=' + str(failure),
                        str(probe.SOURCE), '-o', str(executable)], check=True, capture_output=True)
        return executable

    def run_probe(self, executable, name, suite='core'):
        directory = self.root / name
        directory.mkdir()
        result = subprocess.run([str(executable), str(directory), suite], capture_output=True, timeout=10,
                                env={**os.environ, 'UBSAN_OPTIONS': 'halt_on_error=1'})
        report = directory / 'si34-probe-000/results.jsonl'
        rows = [json.loads(s) for s in report.read_text().splitlines()]
        return result, report, rows

    def test_complete_host_workload_and_repeated_fresh_reports(self):
        executable = self.compile()
        for i in range(3):
            result, path, rows = self.run_probe(executable, f'normal-{i}')
            self.assertEqual(result.returncode, 0, result.stderr.decode())
            summary = probe.read_report(path, 'host_libc')
            self.assertGreater(summary['checks_passed'], 90)
            self.assertIn('arm_abi_execution', summary['skipped'])
            self.assertIn('os_heap_telemetry', summary['skipped'])
            self.assertEqual([p.name for p in path.parent.iterdir()], ['results.jsonl'])
            self.assertEqual(rows[-1]['case'], 'normal_exit_callback')

    def test_each_bounded_allocation_failure_is_reported_and_released(self):
        # Each allocation in the success path, including both realloc operations.
        for failure in range(1, 25):
            with self.subTest(allocation=failure):
                executable = self.compile(failure)
                result, path, rows = self.run_probe(executable, f'failure-{failure}')
                self.assertEqual(result.returncode, 1, result.stderr.decode())
                for name in ('main_owned_allocations', 'exit_owned_allocations',
                             'main_owned_data_files', 'exit_owned_data_files'):
                    self.assertIn(dict(case=name, status='PASS', value=0), rows)
                self.assertEqual(rows[-1]['case'], 'normal_exit_callback')
                self.assertEqual(rows[-1]['status'], 'FAIL')
                with self.assertRaises(ValueError): probe.read_report(path, 'host_libc')
                self.assertEqual([p.name for p in path.parent.iterdir()], ['results.jsonl'])

    def test_existing_run_directory_and_file_are_preserved(self):
        executable = self.compile()
        existing = self.root / 'si34-probe-000'
        existing.mkdir()
        marker = existing / 'results.jsonl'
        marker.write_bytes(b'unchanged historical result')
        result = subprocess.run([str(executable), str(self.root), 'core'], capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        self.assertEqual(marker.read_bytes(), b'unchanged historical result')
        probe.read_report(self.root / 'si34-probe-001/results.jsonl', 'host_libc')

    def test_missing_exit_failed_case_and_target_mismatch_are_not_success(self):
        executable = self.compile()
        result, path, rows = self.run_probe(executable, 'validation')
        self.assertEqual(result.returncode, 0)
        for changed in (rows[:-1], rows + [dict(case='extra_failure', status='FAIL', value=1)],
                        [r for r in rows if r['case'] != 'malloc_success'],
                        [{**r, 'status': 'FAIL'} if r['case'] == 'file_flush' else r for r in rows]):
            path.write_text('\n'.join(json.dumps(r) for r in changed) + '\n')
            with self.assertRaises(ValueError): probe.read_report(path, 'host_libc')
        path.write_text('\n'.join(json.dumps(r) for r in rows) + '\n')
        with self.assertRaises(ValueError): probe.read_report(path, 'ndless_sdk')

    def test_host_graphics_and_input_are_skipped_not_invented(self):
        executable = self.compile()
        for suite in ('graphics', 'input'):
            result, path, rows = self.run_probe(executable, suite, suite)
            self.assertEqual(result.returncode, 0)
            summary = probe.read_report(path, 'host_libc', suite)
            self.assertIn(suite + '_target_required', summary['skipped'])
            self.assertFalse(any(r['case'].startswith(suite) and r['status'] == 'PASS' for r in rows))


if __name__ == '__main__':
    unittest.main()
