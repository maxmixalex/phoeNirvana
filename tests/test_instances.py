"""Named disk handoff and offline desktop disk tools. Synthetic inputs only."""

import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class Instances(unittest.TestCase):
    def test_native_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            exe = Path(tmp) / "test"
            subprocess.run(
                [
                    "cc",
                    "-std=c11",
                    "-Wall",
                    "-Wextra",
                    "-Werror",
                    "-Isrc/boot_storage",
                    "src/boot_storage/pn_cx_disk.c",
                    "tests/model/named_disk.c",
                    "-o",
                    str(exe),
                ],
                cwd=ROOT,
                check=True,
            )
            subprocess.run([str(exe)], check=True)

    @unittest.skipUnless(shutil.which("node"), "needs Node.js")
    def test_browser_engine(self) -> None:
        subprocess.run(["node", "tools/cx_gui/test.mjs"], cwd=ROOT, check=True)
