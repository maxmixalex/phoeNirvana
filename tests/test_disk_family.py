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
            disk = root / "phoe-os.pnsc"
            header = root / "expected_image.h"
            header.write_text("static const unsigned char pn_expected_header[128]={0};\n")
            base = root / "base"
            base.write_bytes(bytes(512))
            specs = []
            for i in range(1, 5):
                sectors = 8192 * i
                path = root / f"disk-{i}"
                with path.open("wb") as stream:
                    stream.write(bytes(20) + sectors.to_bytes(4, "little"))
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
                            "uuid": f"{i:032x}",
                            "initial_container_sha256": digest,
                        },
                    }
                )
            family = root / "family.json"
            family.write_text(json.dumps({"capacities": list(reversed(specs))}))
            pack(family, base, root)
            payload = root / "payload.pncz.tns"
            self.assertEqual(payload.stat().st_size, 512 + 5 * 2048)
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

            self.assertEqual(play("3"), -1)
            self.assertEqual(play("13"), -1)
            self.assertEqual(play("113"), -1)
            self.assertEqual(play("1113"), -1)
            self.assertEqual(play("122", "full"), -1)
            self.assertFalse(disk.exists())
            for i, buttons in enumerate(("112", "122", "212", "222")):
                self.assertEqual(play(buttons), i)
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
                disk.unlink()
            with payload.open("r+b") as stream:
                stream.seek(512)
                stream.write(b"X")
            self.assertEqual(play("112"), -1)
            self.assertFalse(disk.exists())
            self.assertEqual(list(docs.iterdir()), [])
