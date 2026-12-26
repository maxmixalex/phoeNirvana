"""Exercise touchpad click decoding and down-counter wrap without a handheld."""

import subprocess
import tempfile
import unittest
from pathlib import Path


class BootArrows(unittest.TestCase):
    def test_direction_and_release(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "arrows"
            subprocess.run(
                [
                    "cc",
                    "-std=c11",
                    "-Wall",
                    "-Wextra",
                    "-Werror",
                    "-Isrc/launcher_v2",
                    "tests/model/boot_arrows.c",
                    "-o",
                    binary,
                ],
                cwd=Path(__file__).resolve().parents[1],
                check=True,
            )
            subprocess.run([binary], check=True)
