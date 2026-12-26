"""Check the late-CX battery, USB and panel handoffs using synthetic fields."""

import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class CXPower(unittest.TestCase):
    def test_supply_and_brightness(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            exe = Path(tmp) / "cx-power"
            subprocess.run(
                [
                    "cc",
                    "-std=c11",
                    "-Wall",
                    "-Wextra",
                    "-Werror",
                    "-Isrc/cx_power",
                    "src/cx_power/handoff.c",
                    "src/cx_power/monitor.c",
                    "src/cx_power/charge_events.c",
                    "tests/model/cx_power.c",
                    "-o",
                    str(exe),
                ],
                cwd=ROOT,
                check=True,
            )
            subprocess.run([str(exe)], check=True)
