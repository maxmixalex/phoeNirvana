"""Actual C adapter tests against a simulated original file-service ABI."""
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


class Rel31AdapterTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        compiler = os.environ.get("CC") or shutil.which("cc") or shutil.which("gcc")
        if compiler is None:
            raise RuntimeError("A host C compiler is required")
        cls.tmp = tempfile.TemporaryDirectory(prefix="si3-rel31-adapter-")
        cls.addClassCleanup(cls.tmp.cleanup)
        cls.binary = Path(cls.tmp.name) / "adapter-test"
        cls.reports = []
        cls.sources = [ROOT / "src/stock_container/pnsc_transaction.c",
                       ROOT / "src/stock_container/pnst_rel31_io.c",
                       ROOT / "tests/model/si3_rel31_adapter.c"]
        cls.command = [compiler, "-std=c11", "-O2", "-g", "-Wall", "-Wextra", "-Werror",
                       "-pedantic", "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
                       "-I", str(ROOT / "src/stock_container"),
                   "-I", str(ROOT / "src/virtual_disk"),
                       *map(str, cls.sources), "-o", str(cls.binary)]
        result = subprocess.run(cls.command, capture_output=True, text=True)
        if result.returncode:
            raise RuntimeError(result.stdout + result.stderr)

    def run_suite(self, suite):
        leaks = os.environ.get("PNST_TEST_LEAKS", "0")
        env = dict(os.environ, ASAN_OPTIONS=f"detect_leaks={leaks}:abort_on_error=1",
                   UBSAN_OPTIONS="halt_on_error=1:print_stacktrace=1")
        start = time.monotonic()
        result = subprocess.run([str(self.binary), suite], env=env, capture_output=True,
                                text=True, timeout=60)
        self.reports.append(dict(suite=suite, exit_code=result.returncode,
                                 seconds=round(time.monotonic() - start, 6),
                                 stdout=result.stdout, stderr=result.stderr))
        if report_path := os.environ.get("PNST_REL31_TEST_REPORT"):
            files = self.sources + [ROOT / "src/stock_container/pnsc_transaction.h",
                                    ROOT / "src/stock_container/pnst_rel31_io.h", Path(__file__)]
            report = dict(schema="si3-rel31-adapter-tests/1", compiler_command=self.command,
                          sanitizers=["address", "undefined"], leak_detection=leaks == "1",
                          runs=self.reports, physical_execution=False,
                          original_rel_filesystem_execution=False,
                          source_sha256={str(p.relative_to(ROOT)):
                                         hashlib.sha256(p.read_bytes()).hexdigest() for p in files})
            Path(report_path).write_text(json.dumps(report, indent=2) + "\n")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["status"], "PASS")
        self.assertGreater(report["cases"], 0)
        self.assertLess(report["owner_bytes"], 256)

    def test_full_header_validation_is_pure(self):
        self.run_suite("header")

    def test_exact_transfer_and_changed_commit_handle(self):
        self.run_suite("healthy")

    def test_every_write_path_callback_failure(self):
        self.run_suite("faults")

    def test_every_recovery_path_callback_failure(self):
        self.run_suite("opening")

    def test_epoch_and_identity_revocation(self):
        self.run_suite("identity")

    def test_buffer_and_file_bounds(self):
        self.run_suite("bounds")


if __name__ == "__main__":
    unittest.main()
