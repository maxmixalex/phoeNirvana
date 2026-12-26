"""Exercise the shipping writer with synthetic sectors and a host file boundary."""

import hashlib
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from si34_launcher_handoff.disk_family import pack

ROOT = Path(__file__).resolve().parents[1]


class DiskFamily(unittest.TestCase):
    def test_install(self) -> None:
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            docs = root / "documents"
            docs.mkdir()
            disk = docs / "disk.pnsc.tns"
            header = root / "expected_image.h"
            header.write_text("static const unsigned char pn_expected_header[128]={0};\n")
            base = root / "base"
            base.write_bytes(bytes(512))
            specs = []
            for i in range(1, 6):
                sectors = 8192 * i
                path = root / f"disk-{i}"
                with path.open("wb") as stream:
                    stream.write(bytes(20) + sectors.to_bytes(4, "little"))
                    stream.seek(32)
                    stream.write(bytes(15) + bytes([i * 16]))
                    stream.seek(2048)
                    stream.write(b"Q" * 2048 + b"\xff" * 4096 + b"Q" * 2048)
                    stream.truncate(22528 + sectors * 2048)
                with path.open("rb") as stream:
                    digest = hashlib.file_digest(stream, "sha256").hexdigest()
                binding = root / f"{i}.json"
                binding.write_text(json.dumps({"inputs": {"container": {"path": str(path)}}}))
                specs.append(
                    {
                        "binding": {"path": str(binding)},
                        "storage": {
                            "sectors": sectors,
                            "uuid": f"{i * 16:032x}",
                            "initial_container_sha256": digest,
                        },
                    }
                )
            family = root / "family.json"
            family.write_text(json.dumps({"capacities": list(reversed(specs[:4]))}))
            pack(family, base, root, root / "disk-5")
            payload = root / "payload.pncz.tns"
            self.assertEqual(payload.stat().st_size, 512 + 6 * 2048)
            sdk = "legacy/CM24/source/boot/compressed/vendor/7zip"
            exe = root / "setup"
            subprocess.run(
                [
                    "cc",
                    "-O2",
                    "-std=c11",
                    "-D_DEFAULT_SOURCE",
                    "-DZ7_SFX",
                    "-Wall",
                    "-Werror",
                    "-ffunction-sections",
                    "-fdata-sections",
                    "-Wl,--gc-sections",
                    f"-I{root}",
                    f"-I{sdk}",
                    "-Isrc/nest",
                    "-Isrc/stock_container",
                    "src/stock_container/pnsc_transaction.c",
                    "-Isrc/launcher_v2",
                    "tests/model/si34_disk_setup_shim.c",
                    "src/launcher_v2/disk_setup.c",
                    f"{sdk}/Sha256.c",
                    "-o",
                    exe,
                ],
                cwd=ROOT,
                check=True,
            )

            def play(buttons: str, fault: str = "ok") -> int:
                return int(subprocess.check_output([exe, root, fault, buttons]))

            backup = disk.with_name("backup.pnsc.tns")
            backup.write_bytes(b"saved")
            self.assertEqual(play(""), -1)
            self.assertEqual(backup.read_bytes(), b"saved")
            backup.unlink()
            self.assertEqual(play("9"), -1)
            self.assertEqual(play("29"), -1)
            self.assertEqual(play("009"), -1)
            self.assertEqual(play("02"), -1)
            self.assertEqual(play("1002"), -1)
            self.assertEqual(play("2102"), -1)
            self.assertEqual(play("5102"), -1)
            self.assertEqual(play("22", "full"), -1)
            self.assertFalse(disk.exists())
            # Exit, start, On, Back followed by start, Exit (no Grow at 80 MiB).
            for i, buttons in enumerate(("123", "221", "329", "4201", "522")):
                self.assertEqual(play(buttons), i if i in (1, 3) else -1)
                self.assertEqual(play(""), i)
                with disk.open("rb") as stream:
                    self.assertEqual(
                        hashlib.file_digest(stream, "sha256").hexdigest(),
                        specs[i]["storage"]["initial_container_sha256"],
                    )
                with disk.open("r+b") as stream:
                    stream.seek(4096)
                    stream.write(b"edit")
                self.assertEqual(play(""), i)
                with disk.open("rb") as stream:
                    stream.seek(4096)
                    self.assertEqual(stream.read(4), b"edit")
                legacy = root / "phoe-os.pnsc"
                legacy.write_bytes(disk.read_bytes()[:24])
                self.assertEqual(play(""), i)
                disk.unlink()
                self.assertEqual(play("9"), -1)
                self.assertTrue(legacy.exists())
                legacy.unlink()
            with payload.open("r+b") as stream:
                stream.seek(512)
                stream.write(b"X")
            self.assertEqual(play("12"), -1)
            self.assertFalse(disk.exists())
            self.assertEqual(list(docs.iterdir()), [])
