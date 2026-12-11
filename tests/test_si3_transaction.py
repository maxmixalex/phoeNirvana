"""Compile and exercise the actual bounded native transaction module."""
import json
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]


class TransactionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        compiler = os.environ.get("CC") or shutil.which("cc") or shutil.which("gcc")
        if compiler is None:
            raise RuntimeError("A host C compiler is required for native transaction tests")
        cls.tmp = tempfile.TemporaryDirectory(prefix="si3-transaction-")
        cls.addClassCleanup(cls.tmp.cleanup)
        cls.binary = Path(cls.tmp.name) / "transaction-test"
        cls.reports = []
        command = [compiler, "-std=c11", "-O2", "-g", "-Wall", "-Wextra", "-Werror",
                   "-pedantic", "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
                   "-I", str(ROOT / "src/stock_container"),
                   str(ROOT / "src/stock_container/pnsc_transaction.c"),
                   str(ROOT / "tests/model/si3_transaction.c"), "-o", str(cls.binary)]
        result = subprocess.run(command, capture_output=True, text=True)
        cls.compile_command = command
        if result.returncode:
            raise RuntimeError(result.stdout + result.stderr)

    def run_suite(self, name):
        # The Work executor uses ptrace; LeakSanitizer cannot run under it.
        # This module allocates no heap. Address/undefined checks remain on.
        leaks = os.environ.get("PNST_TEST_LEAKS", "0")
        env = dict(os.environ, ASAN_OPTIONS=f"detect_leaks={leaks}:abort_on_error=1",
                   UBSAN_OPTIONS="halt_on_error=1:print_stacktrace=1")
        started = time.monotonic()
        result = subprocess.run([str(self.binary), name], capture_output=True,
                                text=True, env=env, timeout=180)
        self.reports.append(dict(suite=name, exit_code=result.returncode,
                                 seconds=round(time.monotonic() - started, 6),
                                 stdout=result.stdout, stderr=result.stderr))
        report_path = os.environ.get("PNST_TEST_REPORT")
        if report_path:
            sources = [ROOT / "src/stock_container/pnsc_transaction.c",
                       ROOT / "src/stock_container/pnsc_transaction.h",
                       ROOT / "tests/model/si3_transaction.c", Path(__file__)]
            receipt = dict(schema="si3-native-transaction-tests/1",
                           compiler_command=self.compile_command,
                           sanitizers=["address", "undefined"],
                           leak_detection=leaks == "1", runs=self.reports,
                           source_sha256={str(p.relative_to(ROOT)):
                                          hashlib.sha256(p.read_bytes()).hexdigest()
                                          for p in sources},
                           physical_execution=False)
            Path(report_path).write_text(json.dumps(receipt, indent=2) + "\n")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["status"], "PASS")
        self.assertGreater(report["cases"], 0)
        self.assertLessEqual(report["context_bytes"], 8192)

    def test_durable_bytes_exact_retries_and_ack_loss(self):
        self.run_suite("happy")

    def test_every_callback_failure_and_every_descriptor_tear(self):
        self.run_suite("faults")

    def test_repeatedly_interrupted_recovery(self):
        self.run_suite("recovery")

    def test_committed_payload_corruption_never_falls_back(self):
        self.run_suite("corruption")

    def test_incomplete_creation_capacity_and_enospc(self):
        self.run_suite("creation")

    def test_weak_flush_is_an_explicit_failing_negative_control(self):
        self.run_suite("weak")


if __name__ == "__main__":
    unittest.main()
