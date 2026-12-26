"""Exercise the raw NAND command path with sparse, synthetic inputs only."""

import shlex
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "tools" / "prepare_cx.py"


class PrepareCX(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.dumps = self.root / "machine's dumps"
        self.dumps.mkdir()
        self.rom = self.dumps / "boot1.img.tns"
        self.rom.write_bytes(bytes(512 << 10))
        self.raw = self.root / "NAND backup.raw"
        self.board = self.dumps / "board.tns"
        self.manuf = self.dumps / "manuf.img.tns"
        self.harness = self.root / "phoe-harness"
        header = bytearray(128 << 10)
        struct.pack_into("<I", header, 0, 0x796EB03C)
        struct.pack_into("<HH", header, 0x804, 0x10, 1)
        struct.pack_into("<I", header, 0x818, 0x4C9E5F91)
        struct.pack_into("<4I", header, 0x82C, 0x320000, len(header), 0x2C0000, 0x400000)
        struct.pack_into("<I", header, 0x840, 0x12)
        self.manuf.write_bytes(header)
        report = bytearray(192)
        struct.pack_into("<4sI", report, 0, b"PNBI", 1)
        struct.pack_into("<I", report, 28, 0x10000101)
        report[56:184] = header[:4] + header[0x804:0x808] + header[0x818:0x890]
        self.board.write_bytes(report)
        with self.raw.open("wb") as file:
            file.write(header[:2048] + b"\xff" * 64 + header[2048:4096])
            file.truncate(65536 * 2112)

    def invoke(self, *args: str, error: str = "") -> list[str]:
        cmd: list[str | Path] = [
            sys.executable,
            SCRIPT,
            "--harness",
            self.harness,
            self.dumps,
            "--raw",
            self.raw,
        ]
        proc = subprocess.run([*cmd, *args], capture_output=True, text=True, check=False)
        if error:
            self.assertEqual(proc.returncode, 2, proc.stderr)
            self.assertIn(error, proc.stderr)
            self.assertFalse(proc.stdout)
        else:
            self.assertEqual(proc.returncode, 0, proc.stderr)
        return shlex.split(proc.stdout)

    def test_raw_command_uses_existing_dump_and_report_only(self) -> None:
        self.manuf.unlink()
        before = self.raw.stat()
        self.assertEqual(
            self.invoke(),
            [
                str(self.harness),
                "--model",
                "cx",
                "--cx-asic",
                "0x10000101",
                "--boot1",
                str(self.rom),
                "--flash",
                str(self.raw),
                "--entry",
                "0",
            ],
        )
        self.assertEqual(self.raw.stat().st_mtime_ns, before.st_mtime_ns)
        self.assertEqual(set(self.root.iterdir()), {self.dumps, self.raw})

    def test_manuf_in_place_of_report(self) -> None:
        self.board.unlink()
        self.assertNotIn("--cx-asic", self.invoke())
        self.assertIn("0x101", self.invoke("--cx-asic", "0x101"))
        self.manuf.unlink()
        self.invoke(error="board.tns or manuf")

    def test_inconsistent_board_or_manuf(self) -> None:
        self.invoke("--cx-asic", "0x101", error="conflicts")
        with self.manuf.open("r+b") as file:
            file.seek(0x810)  # Deliberately outside the non-identifying PNBI fields.
            file.write(b"x")
        self.invoke(error="manufacturing partition do not match")
        self.manuf.unlink()
        with self.board.open("r+b") as file:
            file.seek(62)
            file.write(b"y")
        self.invoke(error="different hardware")

    def test_reject_partial_and_data_only_images(self) -> None:
        self.raw = self.raw.rename(self.root / "nspire-42.partial.raw")
        self.invoke(error="complete 132 MiB")
        self.raw = self.raw.rename(self.root / "truncated.raw")
        for size in (132 * 1024 * 1024 - 2112, 128 << 20):
            with self.raw.open("r+b") as file:
                file.truncate(size)
            self.invoke(error="complete 132 MiB")

    def test_reject_cas_even_with_matching_metadata(self) -> None:
        self.board.unlink()
        for path, off in ((self.raw, 2112 + 4), (self.manuf, 2048 + 4)):
            with path.open("r+b") as file:
                file.seek(off)
                file.write(b"\x0f")
        self.invoke(error="CX non-CAS")

    def test_raw_does_not_accept_preload_arguments(self) -> None:
        self.invoke("os.tco", "new.img", error="--raw takes no")
        self.rom.unlink()
        self.invoke(error="missing boot1")


if __name__ == "__main__":
    unittest.main()
