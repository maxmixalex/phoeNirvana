"""Failure and lifetime checks of the complete native lifecycle callback."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class Rel31CommitCycleTests(unittest.TestCase):
    def test_full_cycle_order_every_failure_and_no_uncertain_close_retry(self):
        compiler = os.environ.get("CC") or shutil.which("cc") or shutil.which("gcc")
        if not compiler:
            raise RuntimeError("A host C compiler is required")
        with tempfile.TemporaryDirectory(prefix="si3-rel31-cycle-") as directory:
            executable = Path(directory) / "cycle-test"
            command = [compiler, "-std=c11", "-O2", "-g", "-Wall", "-Wextra", "-Werror",
                       "-pedantic", "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
                       "-I", str(ROOT / "src/stock_container"),
                   "-I", str(ROOT / "src/virtual_disk"),
                       str(ROOT / "src/stock_container/pnst_rel31_cycle.c"),
                       str(ROOT / "tests/model/si3_rel31_cycle.c"), "-o", str(executable)]
            subprocess.run(command, check=True, capture_output=True, text=True)
            result = subprocess.run([str(executable)], capture_output=True, text=True, timeout=30,
                                    env=dict(os.environ, ASAN_OPTIONS="detect_leaks=0:abort_on_error=1",
                                             UBSAN_OPTIONS="halt_on_error=1:print_stacktrace=1"))
            if output := os.environ.get("PNST_CYCLE_TEST_REPORT"):
                files = [ROOT / "src/stock_container/pnst_rel31_cycle.c",
                         ROOT / "src/stock_container/pnst_rel31_cycle.h",
                         ROOT / "src/stock_container/pnst_rel31_io.h",
                         ROOT / "src/stock_container/pnsc_transaction.h",
                         ROOT / "tests/model/si3_rel31_cycle.c", Path(__file__)]
                report = dict(schema="si3-rel31-commit-cycle-tests/1", compiler_command=command,
                              exit_code=result.returncode, stdout=result.stdout, stderr=result.stderr,
                              sanitizers=["address", "undefined"], leak_detection=False,
                              original_rel_filesystem_execution=False, physical_execution=False,
                              source_sha256={str(p.relative_to(ROOT)):
                                             hashlib.sha256(p.read_bytes()).hexdigest() for p in files})
                Path(output).write_text(json.dumps(report, indent=2) + "\n")
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            report = json.loads(result.stdout)
            self.assertEqual(report["status"], "PASS")
            self.assertEqual(report["cases"], 27)
            self.assertLess(report["cycle_bytes"], 256)


if __name__ == "__main__":
    unittest.main()
