"""Exercise the shipping writer with synthetic sectors and a host file boundary."""

import hashlib
import json
import struct
import subprocess
import tempfile
import unittest
import zlib
from pathlib import Path

from grow_disk import CX_PREFIX, PREFIX, SIZES
from si34_launcher_handoff.disk_family import pack, pack_pages, pack_unified

ROOT = Path(__file__).resolve().parents[1]


def compile_writer(root: Path) -> Path:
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
    return exe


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
            specs: list[dict[str, dict[str, str | int]]] = []
            for i in range(1, 6):
                sectors = 8192 * i
                path = root / f"disk-{i}"
                with path.open("wb") as writer:
                    writer.write(bytes(20) + sectors.to_bytes(4, "little"))
                    writer.seek(32)
                    writer.write(bytes(15) + bytes([i * 16]))
                    writer.seek(2048)
                    writer.write(b"Q" * 2048 + b"\xff" * 4096 + b"Q" * 2048)
                    writer.truncate(22528 + sectors * 2048)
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
            exe = compile_writer(root)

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
                with disk.open("r+b") as editor:
                    editor.seek(4096)
                    editor.write(b"edit")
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
            with payload.open("r+b") as editor:
                editor.seek(512)
                editor.write(b"X")
            self.assertEqual(play("2disk;112"), -1)
            self.assertFalse(disk.exists())
            self.assertEqual(list(docs.iterdir()), [payload])

    def test_unified(self) -> None:
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            docs = root / "documents"
            docs.mkdir()

            # Synthetic streams and sparse template files. The host shim tests
            # layout/selection, not decompression or the guest entry point.
            def templates(folder: Path, prefix: bytes) -> Path:
                folder.mkdir()
                rows = []
                for mib in SIZES:
                    disk = folder / f"{mib}.pnsc"
                    uid = prefix + bytes([mib])
                    with disk.open("wb") as stream:
                        stream.write(b"PNSTX03\0")
                        stream.seek(20)
                        stream.write(struct.pack("<I", mib * 512))
                        stream.seek(32)
                        stream.write(uid)
                        stream.truncate(22528 + (mib << 20))
                    with disk.open("rb") as stream:
                        digest = hashlib.file_digest(stream, "sha256").hexdigest()
                    rows.append(
                        {
                            "file": disk.name,
                            "storage": {
                                "sectors": mib * 512,
                                "uuid": uid.hex(),
                                "initial_container_sha256": digest,
                            },
                        }
                    )
                family = folder / "family.json"
                family.write_text(json.dumps({"capacities": rows}))
                return family

            cm, cx = root / "cm", root / "cx"
            head = bytearray(128)
            head[:8] = b"PNCZ\x01\0\x80\0"
            data = bytes(128)
            struct.pack_into("<I", head, 12, len(data))
            struct.pack_into("<I", head, 36, zlib.crc32(data))
            head[72:104] = hashlib.sha256(data).digest()
            head[108] = 2
            struct.pack_into("<I", head, 104, zlib.crc32(head))
            primary = root / "stream"
            primary.write_bytes(head + data)
            (root / "expected_image.h").write_text(
                "static const unsigned char pn_expected_header[128]={"
                + ",".join(map(str, head))
                + "};\n"
            )
            block = b"\x1f\0\x01\0" + bytes([255]) * 256 + b"\xe7\x50" + bytes(5)
            second = root / "stream.pn4"
            second.write_bytes(
                struct.pack("<4sI", b"PNL4", 23 << 20)
                + (struct.pack("<I", len(block)) + block) * 368
            )
            pack(templates(cm, PREFIX), primary, cm)
            pack_pages(templates(cx, CX_PREFIX), cx)
            legacy = cm / "payload.pncz.tns"
            pages = cx / "disk.pages"
            pack_unified(legacy, second, pages, root)
            exe = compile_writer(root)
            payload = (root / legacy.name).rename(docs / legacy.name)
            full = payload.read_bytes()
            slim = primary.read_bytes() + second.read_bytes()
            self.assertEqual(full, slim + legacy.read_bytes()[256:] + pages.read_bytes())

            def play(host: str, keys: str = "") -> int:
                return int(subprocess.check_output([exe, root, host, keys]))

            disk = docs / "disk.pnsc.tns"
            prefs = docs / "boot.pnmi.tns"
            self.assertEqual(play("tail", "cm"), 1)
            self.assertEqual(play("tail", "cx"), 1)
            for host, other, folder in (("cm", "cx", cm), ("cx", "cm", cx)):
                for i, mib in enumerate(SIZES):
                    self.assertEqual(play(host, f"2disk;1{i + 1}21"), i)
                    self.assertEqual(play(host), i)
                    saved = prefs.read_bytes()
                    self.assertEqual(play(other), -1)
                    self.assertEqual(play(other, "[Select disk][disk]09"), -1)
                    self.assertEqual(prefs.read_bytes(), saved)
                    with disk.open("rb") as current, (folder / f"{mib}.pnsc").open("rb") as ref:
                        self.assertEqual(
                            hashlib.file_digest(current, "sha256").digest(),
                            hashlib.file_digest(ref, "sha256").digest(),
                        )
                    disk.unlink()
                    prefs.unlink()
            for cut in (slim, slim[:-1], full[:-1], full + b"x", full[: legacy.stat().st_size]):
                payload.write_bytes(cut)
                self.assertEqual(play("tail", "cm"), int(cut == slim))
                self.assertEqual(play("tail", "cx"), 0)
                for host in ("cm", "cx"):
                    self.assertEqual(play(host, "2disk;112"), -1)
                    self.assertFalse(disk.exists())
            payload.write_bytes(legacy.read_bytes())
            self.assertEqual(play("tail", "cm"), 1)
            self.assertEqual(play("cx", "2disk;112"), -1)
            self.assertFalse(disk.exists())
            self.assertEqual(play("cm", "2disk;1121"), 0)
            with pages.open("r+b") as stream:
                stream.seek(800)
                stream.write(b"x")
            with self.assertRaises(ValueError):
                pack_unified(legacy, second, pages, root / "bad")
