"""Strict ordinary-file recovery: real C implementation and explicit controls."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]


class StrictTransactionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory(prefix='pnst-strict-')
        cls.addClassCleanup(cls.tmp.cleanup)
        cls.binary = Path(cls.tmp.name) / 'strict'
        cls.sources = [ROOT / p for p in ('src/stock_container/pnsc_transaction.c',
            'src/stock_container/pnsc_transaction.h', 'tests/model/si3_transaction.c',
            'tests/model/si34_transaction_strict.c', 'tests/test_si34_transaction_strict.py')]
        cc = os.environ.get('CC') or shutil.which('cc')
        if not cc:
            raise RuntimeError('Host C compiler required')
        cls.command = [cc, '-std=c11', '-O2', '-g', '-Wall', '-Wextra', '-Werror', '-pedantic',
            '-fsanitize=address,undefined', '-fno-omit-frame-pointer',
            '-I', str(ROOT / 'src/stock_container'), str(cls.sources[0]), str(cls.sources[3]),
            '-o', str(cls.binary)]
        subprocess.run(cls.command, capture_output=True, check=True)
        cls.runs = []

    def suite(self, name):
        env = dict(os.environ, ASAN_OPTIONS='detect_leaks=0:abort_on_error=1',
            UBSAN_OPTIONS='halt_on_error=1:print_stacktrace=1')
        start = time.monotonic()
        r = subprocess.run([str(self.binary), name], env=env, capture_output=True, text=True, timeout=180)
        self.runs.append(dict(suite=name, exit_code=r.returncode, stdout=r.stdout, stderr=r.stderr,
            seconds=round(time.monotonic() - start, 6)))
        destination = os.environ.get('PNST_STRICT_REPORT')
        if destination:
            Path(destination).write_text(json.dumps(dict(schema='si34-strict-transaction-tests/1',
                command=self.command, source_sha256={str(p.relative_to(ROOT)):
                    hashlib.sha256(p.read_bytes()).hexdigest() for p in self.sources},
                runs=self.runs, sanitizers=['address', 'undefined'], physical_execution=False,
                mirrored_draft_executed=False, whole_system_acceptance=False), indent=2) + '\n')
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        report = json.loads(r.stdout)
        self.assertEqual(report['status'], 'PASS')
        self.assertGreater(report['cases'], 0)

    def test_ack_and_repeated_recovery(self): self.suite('happy')
    def test_all_descriptor_bytes_and_payload_corruption(self): self.suite('corruption')
    def test_every_callback_failure_and_descriptor_tear(self): self.suite('faults')
    def test_creation_interruption_and_capacity(self): self.suite('creation')
    def test_repeatedly_interrupted_replay(self): self.suite('recovery')
    def test_legacy_rollback_and_lying_sync_negative_controls(self): self.suite('negative')


if __name__ == '__main__': unittest.main()
