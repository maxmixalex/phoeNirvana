"""Exercise the shipping writer with synthetic sectors and a host file boundary."""

import hashlib
import json
import subprocess
import tempfile
import unittest
import zlib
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
            header.write_text(
                "static const unsigned char pn_expected_header[128]={0};\n"
                "#define PN_OTHER_BASE 768u\n"
                "static const unsigned char pn_other_header[128]={1};\n"
            )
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
                    "src/launcher_v2/disk_grow.c",
                    "src/nest/pn_nest_maintenance.c",
                    "legacy/CM24/source/boot/compressed/crc32.c",
                    f"{sdk}/Sha256.c",
                    "-o",
                    exe,
                ],
                cwd=ROOT,
                check=True,
            )

            prefs = docs / "boot.pnmi.tns"
            payload = payload.rename(docs / payload.name)

            def play(buttons: str, fault: str = "ok") -> int:
                return int(subprocess.check_output([exe, root, fault, buttons]))

            backup = disk.with_name("backup.pnsc.tns")
            backup.write_bytes(b"saved")
            self.assertEqual(play(""), -1)
            self.assertEqual(backup.read_bytes(), b"saved")
            backup.unlink()
            for keys in ("9", "29", "2003", "2disk;9", "2disk;19", "2disk;110009"):
                self.assertEqual(play(keys), -1)
            self.assertEqual(play("2disk;1229", "full"), -1)
            self.assertFalse(disk.exists())
            # Every size returns to the root. Creation alone never starts an OS.
            for i in range(5):
                self.assertEqual(play(f"2disk;1{i + 1}29"), -1)
                self.assertEqual(play(""), -1)
                self.assertEqual(play("111"), i)
                self.assertEqual(play("", "no-scan"), i)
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
                prefs.unlink()
                # With no preferences, even a disk named "disk" must open
                # the menu and ask which system to use before the first start.
                self.assertEqual(play("", "no-scan"), -1)
                self.assertEqual(play("[Select disk][disk][payload][Exit]"), -1)
                self.assertFalse(prefs.exists())
                self.assertEqual(play("[Select disk][disk][payload][Start system]"), i)
                self.assertEqual(play("", "no-scan"), i)
                prefs.unlink()
                with disk.open("rb") as stream:
                    stream.seek(4096)
                    self.assertEqual(stream.read(4), b"edit")
                disk.unlink()

            other = docs / "other.pncz.tns"
            # An alternate runtime can place its shared disk dictionary at a
            # different offset. A renamed copy would miss bugs in this path.
            other.write_bytes(b"\x01" + bytes(767) + payload.read_bytes()[512:])
            self.assertEqual(play("2alpha;[payload]121"), 0)
            first = prefs.read_bytes()
            self.assertEqual(len(first), 1392)
            for pos in (0, 696):
                self.assertEqual(first[pos : pos + 8], b"PNMI0001")
                self.assertEqual(
                    zlib.crc32(first[pos : pos + 692]),
                    int.from_bytes(first[pos + 692 : pos + 696], "little"),
                )
            # Same size, independent images and payloads, sticky default only on Start.
            self.assertEqual(play("3bravo;[other]129"), -1)
            self.assertEqual(play("2[bravo]1", "rejected"), 0)

            def chosen(disk_name: str, image: str, keys: str = "") -> None:
                out = subprocess.run(
                    [exe, root, "show", keys], capture_output=True, check=True, text=True
                )
                self.assertEqual(out.stdout, "0\n")
                self.assertEqual(
                    out.stderr,
                    f"/documents/{disk_name}.pnsc.tns /documents/{image}.pncz.tns\n",
                )

            chosen("alpha", "payload")
            chosen("bravo", "other", "2[bravo]1")
            saved = prefs.read_bytes()
            chosen("bravo", "other")
            self.assertEqual(saved, prefs.read_bytes())
            chosen("alpha", "payload", "2[alpha]1")
            chosen("alpha", "other", "4[other]1")
            chosen("alpha", "other")
            # A torn last record must recover the previous valid snapshot.
            prefs.write_bytes(saved[:800])
            chosen("alpha", "payload")
            self.assertEqual(play("3alpha;09"), -1)
            self.assertEqual(play("3backup;09"), -1)
            other.unlink()
            # An absent payload must never cause an unrequested fallback.
            self.assertEqual(play("2[bravo]009"), -1)
            chosen("alpha", "payload")
            for stem in ("alpha", "bravo"):
                (docs / f"{stem}.pnsc.tns").unlink()
            prefs.unlink()
            with payload.open("r+b") as stream:
                stream.seek(512)
                stream.write(b"X")
            self.assertEqual(play("2disk;112"), -1)
            self.assertFalse(disk.exists())
            self.assertEqual(list(docs.iterdir()), [payload])
