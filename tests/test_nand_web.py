"""Exercise the real NavNet decoder without a calculator, firmware or a network."""

import shutil
import subprocess
import unittest
from pathlib import Path

WEB = Path(__file__).resolve().parents[1] / "tools/nand/web"


class BackupTest(unittest.TestCase):
    @unittest.skipUnless(shutil.which("node"), "requires Node.js")
    def test_protocol(self) -> None:
        subprocess.run(["node", str(WEB / "test.js")], check=True, timeout=60)
