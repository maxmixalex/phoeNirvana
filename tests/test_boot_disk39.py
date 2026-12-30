"""Interrupted publication and resource reallocation through Boot Manager."""

import io
import os
import struct
import subprocess
import tempfile
import unittest
import zipfile
import zlib
from pathlib import Path
from typing import TYPE_CHECKING

from boot_disk39 import (
    DIR,
    EMBED,
    ENTRY,
    FILE,
    HEADER,
    LOG,
    MAGIC,
    PACKAGE,
    resource_key,
    resource_manifest,
)
from boot_layers import CM, CX, digest
from boot_package import DESCRIPTOR_SIZE, GUEST_TAG, HOST_TAG, PROFILE, bundle, compact_layout, pnos

if TYPE_CHECKING:
    from tests.model.disk_pages import compile_manager, identity, package
else:
    from model.disk_pages import compile_manager, identity, package


PAGE = 2048


def resources(archive: bytes, embed: bytes, *, cas: bool = False) -> bytes:
    """Two archives, a log and editable files in a REL directory tree."""
    payload = bytearray(archive)
    rows = bytearray()
    for kind, name, parent, key, data in (
        (
            PACKAGE,
            b"phoe-os.tcc2" if cas else b"phoe-os.tco2",
            0,
            0xA588 if cas else 0xA5A0,
            archive,
        ),
        (EMBED, b"phoe-embed.zip", 0, 0x973C, embed),
        (LOG, b"phoe-log.bin", 0, 0xA63C, b"\xff" * PAGE),
        (DIR, b"documents", 0, 0x900B, b""),
        (DIR, b"PyLib", 4, 0x09CC, b""),
        (FILE, b"ti_hub.tns", 5, 0x1400, b"installed library"),
        (FILE, b"work.tns", 4, 123, b"X" * 262147),
    ):
        offset = archive.index(data) if kind in (PACKAGE, EMBED) else len(payload)
        if kind == FILE:
            payload.extend(data)
        rows.extend(ENTRY.pack(kind, len(data), offset, zlib.crc32(data), key, parent, name))
    return HEADER.pack(MAGIC, len(rows) // ENTRY.size, zlib.crc32(rows)) + rows + payload


def read_rel(disk: Path, *path: str) -> tuple[int, list[int], bytes]:
    """Walk the active REL root and read direct or indirect data by inode."""
    with disk.open("rb") as f:

        def page(lba: int) -> bytes:
            f.seek((11 + lba) * PAGE)
            return f.read(PAGE)

        def word(b: bytes, pos: int) -> int:
            return int(struct.unpack_from("<I", b, pos)[0])

        master = page(0)
        meta = max((page(word(master, k)) for k in (80, 84)), key=lambda b: word(b, 4))
        index = page(word(meta, 8))
        assert index[64:68] == b"INDX"

        def inode(number: int) -> bytes:
            b = page(word(index, 64 + 4 * number))
            assert word(b, 4) == number
            return b

        number = 2
        for part in path:
            directory = inode(number)
            pos = 64
            while pos < word(directory, 8) + 64:
                size = directory[pos + 3]
                assert size in (32, 48)
                raw = directory[pos + 18 : pos + 32] + directory[pos + 34 : pos + size]
                if raw[: directory[pos + 7]].decode("utf-16le") == part:
                    number = word(directory, pos + 11)
                    break
                pos += size
            else:
                raise AssertionError(f"missing REL entry {part}")
        node = inode(number)
        amount = word(node, 8)
        pages = (amount + PAGE - 1) // PAGE
        assert word(node, 40) == (0x10102 if pages > 496 else 0x10101)
        sectors: list[int] = []
        for group in range((pages + 495) // 496):
            pointers = inode(word(node, 64 + group * 4)) if pages > 496 else node
            sectors.extend(word(pointers, 64 + i * 4) for i in range(min(496, pages - 496 * group)))
        return number, sectors, b"".join(page(k) for k in sectors)[:amount]


class ResourceIndex(unittest.TestCase):
    def test_existing_directory_keys(self) -> None:
        for name, key in {
            "phoe-os.tco2": 0xA5A0,
            "phoe-os.tcc2": 0xA588,
            "phoe-embed.zip": 0x973C,
            "phoe-log.bin": 0xA63C,
            "documents": 0x900B,
            "PyLib": 0x09CC,
            "ti_hub.tns": 0x1400,
            "ti_image.tns": 0x5333,
            "ti_plotlib.tns": 0x8390,
            "ti_rover.tns": 0x6303,
            "ti_system.tns": 0xD537,
        }.items():
            self.assertEqual(resource_key(name), key)
        for bad in ("", "../x", "é", "x" * 16):
            with self.assertRaises(ValueError):
                resource_key(bad)

    def test_exact_arithmetic_resources_have_their_own_key(self) -> None:
        stream = io.BytesIO()
        with zipfile.ZipFile(stream, "w") as archive:
            archive.writestr("embedresources.zip", b"inner")
        data = resource_manifest(stream.getvalue(), "tct2", False)
        magic, count, crc = HEADER.unpack_from(data)
        self.assertEqual((magic, count), (MAGIC, 3))
        self.assertEqual(crc, zlib.crc32(data[HEADER.size : HEADER.size + ENTRY.size * count]))
        row = ENTRY.unpack_from(data, HEADER.size)
        self.assertEqual((row[4], row[6].rstrip(b"\0")), (0xA5AA, b"phoe-os.tct2"))
        self.assertEqual(data[HEADER.size + ENTRY.size * count :], stream.getvalue())
        with self.assertRaises(ValueError):
            resource_manifest(stream.getvalue(), "tns", False)


class ResourceUpgrade(unittest.TestCase):
    def test_recovery_and_different_extents(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            run = compile_manager(root)
            folder = root / "documents/os"
            folder.mkdir(parents=True)
            package(folder / "full.pnos.tns")
            record = root / "documents/boot/example"
            disk = record / "disk.pnvd.tns"
            partial = record / "partial.pnvd.tns"
            old = record / "rollback.pnvd.tns"

            def keys(sequence: str) -> int:
                return int(subprocess.check_output([run, root, "ok", sequence], timeout=15))

            self.assertEqual(keys("1example;111"), 0)
            version, instance = identity(disk)
            self.assertEqual(version, 74)
            # Power loss after publishing the rollback name, before the new disk.
            partial.write_bytes(disk.read_bytes()[:32768])
            disk.rename(old)
            self.assertEqual(keys("!"), 0)
            self.assertEqual(identity(disk), (74, instance))
            self.assertFalse(old.exists())
            self.assertFalse(partial.exists())

            # Each new archive crosses another 496-entry indirect pointer page.
            bigger = folder / "bigger.pnos.tns"
            package(bigger, version=75)
            data = bytearray(bigger.read_bytes())
            body = bytes([75, 3]) * 1050000
            offset = 20 + 16 + 36 * 3
            data[offset:] = body
            struct.pack_into("<II", data, 12, len(body), len(data) - 20)
            for i in (0, 1):
                at = 36 + 36 * i
                struct.pack_into("<III", data, at + 4, len(body), 0, zlib.crc32(body))
            struct.pack_into("<I", data, 32, zlib.crc32(data[36:offset]))
            bigger.write_bytes(data)
            self.assertEqual(keys("m511"), -1)
            self.assertEqual(identity(disk), (75, instance))
            self.assertEqual(keys("m511"), -1)
            self.assertEqual(identity(disk), (74, instance))
            # A bad resource must not publish any part of the new installation.
            data[-1] ^= 1
            bigger.write_bytes(data)
            before = disk.read_bytes()
            self.assertEqual(keys("m511"), -1)
            # Only unallocated pages may contain staged bytes. Check every
            # page reachable through the previous allocation map.
            after = disk.read_bytes()
            self.assertEqual(after[: 12 * PAGE], before[: 12 * PAGE])
            for lba in range(8192):
                imap = (12 + lba // 8160) * PAGE + 8
                if (before[imap + lba % 8160 // 4] >> (lba % 4 * 2)) & 3:
                    pos = (11 + lba) * PAGE
                    self.assertEqual(after[pos : pos + PAGE], before[pos : pos + PAGE])
            self.assertFalse(partial.exists())
            self.assertFalse(old.exists())

    def test_version_swap_keeps_documents_and_replays_renames(self) -> None:
        # Real C PNOS/PNRT readers, synthetic streams and two distinct builds.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            docs = root / "documents"
            packages = docs / "os"
            rt = docs / "runtime"
            packages.mkdir(parents=True)
            rt.mkdir()
            host = b"host"
            guests = []
            profiles = []
            archives = []
            for index, (label, n) in enumerate(
                ((b"6.4.0.74", 496 * PAGE - 100), (b"6.4.0.123", 496 * PAGE + 1))
            ):
                body = label * 12000
                embeds = bytes([10 + index]) * n
                outer = b"ZIP" + embeds + b"end"
                archives.append((outer, embeds))
                key = CX + index
                prefix, suffix = b"guest" + label, b"end"
                header = bytearray(b"PNCZ".ljust(128, b"\0"))
                struct.pack_into("<I", header, 36, zlib.crc32(body + prefix + host + suffix))
                profiles.append(PROFILE.pack(1, digest(body), label + b" Non-CAS"))
                guests.append((key, bytes(header) + prefix + suffix, len(prefix)))
                dest = packages / f"version{index}.pnos.tns"
                dest.write_bytes(pnos(key, body, b"", digest(body), resources(outer, embeds), 1))
            # Two guest versions target one host.
            run = compile_manager(root, real=True)
            (rt / "host.pnrt.tns").write_bytes(bundle(HOST_TAG, [(1, host, 0)]))
            (rt / "guest.pnrt.tns").write_bytes(bundle(GUEST_TAG, guests, profiles))

            def keys(sequence: str, cut: str = "", expected: int = 0, cap: int = 65536) -> str:
                result = subprocess.run(
                    [run, root, "cx", sequence],
                    check=False,
                    env={
                        **os.environ,
                        "PN_CUT": cut,
                        "PN_TRACE": "1",
                        "PN_WRITE_COUNT": "1",
                        "PN_STOCK_BYTES": str(cap),
                    },
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                self.assertEqual(result.returncode, expected, result.stderr)
                return result.stderr

            keys("1test;[6.4.0.74]11", cap=20 << 20)
            record = docs / "boot/test"
            disk = record / "disk.pnvd.tns"
            old = record / "rollback.pnvd.tns"
            partial = record / "partial.pnvd.tns"
            _, instance = identity(disk)
            state = docs / "boot/state.pnbr.tns"
            original_state = state.read_bytes()
            # Edit a library and a 256 KiB document in their existing allocations.
            paths = (("documents", "work.tns"), ("documents", "PyLib", "ti_hub.tns"))
            for path in paths:
                _, sectors, _ = read_rel(disk, *path)
                with disk.open("r+b") as f:
                    f.seek((sectors[0] + 11) * PAGE)
                    f.write(b"user edits")
            saved = [read_rel(disk, *path) for path in paths]
            # Maintenance needs the host runtime and known guest catalog, but no
            # installed PNOS. Park the packages to make room, convert this edited
            # volume twice and re-read both documents through their REL inodes.
            parked = root / "parked"
            packages.rename(parked)
            packages.mkdir()
            # A missing system stays selected, but neither timeout nor Enter
            # may start it. Another PNOS only makes upgrade available.
            missing = keys("!")
            self.assertIn("MISSING test [6.4.0.74 Non-CAS] | 6.4.0.74 Non-CAS", missing)
            self.assertIn("! | 0 | 0", missing)
            self.assertIn("written=0", missing)
            self.assertIn("OS Package Missing | Copy .pnos.tns to os/", keys("10x"))
            candidate = packages / "version1.pnos.tns"
            (parked / candidate.name).rename(candidate)
            self.assertIn("OS Package Missing", keys("1[Upgrade][6.4.0.123]0x"))
            self.assertEqual(state.read_bytes(), original_state)
            candidate.rename(parked / candidate.name)
            keys("m4[Convert to Sparse]1", cap=5 << 20)
            self.assertEqual(disk.read_bytes()[56:64], b"PNVS0001")
            keys("m4[Convert to Fixed]1", cap=18 << 20)
            self.assertEqual(identity(disk), (CX, instance))
            self.assertEqual([read_rel(disk, *path) for path in paths], saved)
            packages.rmdir()
            parked.rename(packages)
            restored = keys("!")
            self.assertNotIn("MISSING", restored)
            self.assertIn("version0.pnos.tns", restored)
            before = disk.read_bytes()
            target = packages / "version1.pnos.tns"
            good = target.read_bytes()
            corrupt = bytearray(good)
            corrupt[128 + 65537] ^= 1
            target.write_bytes(corrupt)
            self.assertIn("written=0", keys("m511"))
            self.assertEqual(disk.read_bytes(), before)
            target.write_bytes(good)
            # A payload checksum mismatch must stop before touching the disk.
            guest_file = rt / "guest.pnrt.tns"
            accepted = guest_file.read_bytes()
            wrong = bytearray(accepted)
            wrong[compact_layout(accepted)[0] + DESCRIPTOR_SIZE + 36] ^= 1
            guest_file.write_bytes(wrong)
            self.assertIn("written=0", keys("m511"))
            self.assertEqual(disk.read_bytes(), before)
            guest_file.write_bytes(accepted)
            redo = record / "update.pnvd.tns"
            moving = record / "updating.pnvd.tns"
            redo.write_bytes(b"foreign")
            keys("m511")
            self.assertEqual(redo.read_bytes(), b"foreign")
            redo.unlink()
            no_space = keys("m511", cap=4096)
            self.assertIn("Not enough space", no_space)
            self.assertIn("written=0", no_space)
            self.assertFalse(redo.exists())
            self.assertEqual(disk.read_bytes(), before)

            # Even with only 64 KiB of host space, a pre-commit cut leaves
            # the original archives, identity and user edits reachable.
            keys("m511", "before-commit", 95)
            self.assertTrue(redo.exists() and disk.exists() and not moving.exists())
            self.assertLess(redo.stat().st_size, 65536)
            keys("!")
            self.assertEqual(identity(disk), (CX, instance))
            self.assertEqual(read_rel(disk, "phoe-os.tco2")[2], archives[0][0])
            self.assertEqual([read_rel(disk, *path) for path in paths], saved)

            # After commit the launcher must finish the pending transaction,
            # even across a second reset in the middle of replay.
            keys("m511", "ready", 93)
            self.assertTrue(redo.exists() and moving.exists() and not disk.exists())
            closed = redo.read_bytes()
            redo.write_bytes(closed[:-1])
            keys("!")
            self.assertFalse(disk.exists())
            self.assertEqual(identity(moving), (CX, instance))
            redo.write_bytes(closed)
            keys("!", "mid-update", 96)
            self.assertTrue(redo.exists() and moving.exists() and not disk.exists())
            # Simulate a torn master after both new journal copies reached disk.
            with moving.open("r+b") as stream:
                stream.seek(11 * PAGE)
                stream.write(bytes(PAGE))
            keys("!")
            self.assertEqual(identity(disk), (CX + 1, instance))
            self.assertFalse(redo.exists() or moving.exists())
            keys("m61", "updated", 94)
            self.assertTrue(redo.exists() and disk.exists() and not moving.exists())
            keys("!")
            for index, buttons in ((1, "m61"), (0, "m511"), (1, "m511")):
                trace = keys(buttons)
                self.assertEqual("Older OS" in trace, index == 0)
                written = int(trace.split("written=")[-1])
                payload_size = sum(map(len, archives[index]))
                self.assertGreaterEqual(written, payload_size)
                self.assertLess(written, payload_size + 128 * 1024)
                self.assertFalse(redo.exists() or moving.exists())
                self.assertEqual(identity(disk), (CX + index, instance))
                self.assertEqual(state.read_bytes(), original_state)
                self.assertFalse(old.exists() or partial.exists())
                self.assertEqual([read_rel(disk, *path) for path in paths], saved)
                for name, expected in zip(
                    ("phoe-os.tco2", "phoe-embed.zip"), archives[index], strict=True
                ):
                    self.assertEqual(read_rel(disk, name)[2], expected)

            # Occupy all but the last eight pages in both 16 MiB allocation
            # banks. The replacement must split across free and reclaimed
            # extents. Nothing allocated can change before commit.
            with disk.open("r+b") as f:
                for base in (12, 15):
                    f.seek(base * PAGE + 8)
                    f.write(b"\xaa" * 2040)
                    f.seek((base + 1) * PAGE + 8)
                    f.write(b"\xaa" * 6)
                    f.seek((base + 2) * PAGE)
                    metadata = list(struct.unpack("<512I", f.read(PAGE)))
                    metadata[6:8] = [8, 8192 - 8]
                    metadata[15] = (sum(metadata) + metadata[0] - metadata[15]) & 0xFFFFFFFF
                    f.seek((base + 2) * PAGE)
                    f.write(struct.pack("<512I", *metadata))
            self.assertIn("Not enough space", keys("m511"))
            keys("m511", "ready", 93, cap=3 << 20)
            self.assertGreater(redo.stat().st_size, 1 << 20)
            self.assertLess(redo.stat().st_size, 3 << 20)
            self.assertEqual(read_rel(moving, "phoe-os.tco2")[2], archives[1][0])
            keys("!")
            self.assertEqual(identity(disk), (CX, instance))
            self.assertEqual(read_rel(disk, "phoe-embed.zip")[2], archives[0][1])
            self.assertEqual([read_rel(disk, *path) for path in paths], saved)
            # Interrupt preparation, then grow before retrying. A stale
            # small-disk log must never replay on a larger disk.
            keys("m511", "before-commit", 95, cap=3 << 20)
            keys("m411", "expanding", 97, cap=17 << 20)
            keys("!")
            self.assertEqual(disk.stat().st_size, (32 << 20) + PAGE * 11)
            self.assertEqual(identity(disk), (CX, instance))
            keys("m511")
            self.assertEqual(identity(disk), (CX + 1, instance))
            self.assertEqual(read_rel(disk, "phoe-os.tco2")[2], archives[1][0])
            self.assertEqual([read_rel(disk, *path) for path in paths], saved)

    def test_debug_edition_switch_renames_the_system_archive(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            docs = root / "documents"
            rt = docs / "runtime"
            rt.mkdir(parents=True)
            (docs / "os").mkdir()
            exe = compile_manager(root, real=True, debug_allow_cas=True)
            host = b"resident"
            profiles = []
            guests = []
            for key, edition in ((CX, b"Non-CAS"), (CM, b"CAS")):
                body = edition * 30
                archive = b"ZIP" + edition
                manifest = resources(archive, edition, cas=key == CM)
                path = docs / "os" / f"{key}.pnos.tns"
                path.write_bytes(pnos(key, body, b"", digest(body), manifest, 1))
                header = bytearray(b"PNCZ".ljust(128, b"\0"))
                struct.pack_into("<I", header, 36, zlib.crc32(body + b"G" + host + b"S"))
                guests.append((key, bytes(header) + b"GS", 1))
                profiles.append(PROFILE.pack(1, digest(body), b"6.4.0.74 " + edition))
            (rt / "host.pnrt.tns").write_bytes(bundle(HOST_TAG, [(1, host, 0)]))
            (rt / "guest.pnrt.tns").write_bytes(
                bundle(GUEST_TAG, guests, profiles, debug_allow_cas=True)
            )

            def menu(sequence: str) -> None:
                subprocess.check_output([exe, root, "cx", sequence], timeout=15)

            menu("1test;[6.4.0.74 Non-CAS]11")
            disk = docs / "boot/test/disk.pnvd.tns"
            _, instance = identity(disk)
            document = read_rel(disk, "documents", "work.tns")
            for key, old, new, name in (
                (CM, "phoe-os.tco2", "phoe-os.tcc2", b"CAS"),
                (CX, "phoe-os.tcc2", "phoe-os.tco2", b"Non-CAS"),
            ):
                menu("m511")
                self.assertEqual(identity(disk), (key, instance))
                self.assertEqual(read_rel(disk, new)[2], b"ZIP" + name)
                self.assertEqual(read_rel(disk, "documents", "work.tns"), document)
                with self.assertRaisesRegex(AssertionError, "missing REL entry"):
                    read_rel(disk, old)
                menu("!")
