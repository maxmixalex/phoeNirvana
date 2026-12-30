"""Use synthetic bindings with the real scatter reader and OS replacement check."""

import random
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path
from zlib import crc32

from boot_layers import CM, digest
from boot_package import (
    DESCRIPTOR_SIZE,
    ENTRY,
    GUEST_TAG,
    HOST_LIMIT,
    HOST_TAG,
    LINK,
    PROFILE,
    SPANS,
    bundle,
    compact_layout,
    pnos,
    resolve_runtime,
)

ROOT = Path(__file__).resolve().parents[1]


class CompactRuntime(unittest.TestCase):
    def test_scattered_image_and_replacement(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            exe = folder / "test"
            codec = "legacy/CM24/source/boot/compressed"
            subprocess.run(
                [
                    "cc",
                    "-std=c11",
                    "-O2",
                    "-Wall",
                    "-Werror",
                    f"-I{codec}",
                    "-Isrc/launcher_v2",
                    "src/launcher_v2/boot_package.c",
                    "tests/model/runtime_reader.c",
                    f"{codec}/crc32.c",
                    "-o",
                    exe,
                ],
                cwd=ROOT,
                check=True,
            )
            runtime = folder / "runtime"
            runtime.mkdir()
            systems = folder / "os"
            systems.mkdir()
            host = b"host service"
            payload = b"pnos" * 27000
            prefix = b"p" * 19500
            middle = b"middle" * 700
            profiles = []
            rows = []
            images = []
            for i in range(36):
                edits = (
                    bytes(range(255)) * 60 + bytes([i]) * 8101 + random.Random(i).randbytes(15500)
                )
                suffix = struct.pack("<III", 1024, len(middle), len(edits)) + middle + edits
                stream = payload + prefix + host + suffix
                header = bytearray(b"PNCZ".ljust(128, b"\x00"))
                struct.pack_into("<I", header, 36, crc32(stream))
                profiles.append(
                    PROFILE.pack(2, digest(payload), f"5.{i // 4}.0.{257 + i % 4} CAS".encode())
                )
                rows.append((CM + i, bytes(header) + prefix + suffix, len(prefix)))
                images.append(bytes(header) + stream)
            hosts = bundle(HOST_TAG, [(2, host, 0)])
            (runtime / "host.pnrt.tns").write_bytes(hosts)
            catalog = bundle(GUEST_TAG, rows, profiles)
            self.assertGreater(len(catalog), HOST_LIMIT)
            self.assertLess(len(catalog), sum(len(row[1]) for row in rows))
            guest = runtime / "guest.pnrt.tns"
            guest.write_bytes(catalog)
            src = systems / "fixture.pnos.tns"

            def read() -> subprocess.CompletedProcess[bytes]:
                return subprocess.run([exe, "17", systems, src], capture_output=True, check=False)

            for i, (key, body, cut) in enumerate(rows):
                self.assertEqual(
                    resolve_runtime(
                        hosts,
                        catalog,
                        key,
                        digest(payload),
                        2,
                    ),
                    (host, body, cut),
                )
                src.write_bytes(pnos(key, payload, b"ignored", digest(payload), b"files", 0))
                result = read()
                self.assertEqual(result.returncode, 0, i)
                self.assertIn(b"catalog 36 seeks 0 ", result.stderr)
                self.assertTrue(images[i] == result.stdout)
            # Reading one binding does not load other guest descriptors.
            descriptors, pool = compact_layout(catalog)
            other = bytearray(catalog)
            other[descriptors] ^= 1
            guest.write_bytes(other)
            self.assertEqual(read().returncode, 0)
            pos = descriptors + DESCRIPTOR_SIZE * (len(rows) - 1)
            _, _, off, packed = LINK.unpack_from(catalog, pos + 128 + SPANS.size)
            self.assertGreater(packed, 0)
            self.assertGreaterEqual(off, pool)
            descriptor = bytearray(catalog)
            descriptor[pos] ^= 1
            profile = bytearray(catalog)
            _, at, _, _ = ENTRY.unpack_from(catalog, 8 + ENTRY.size * (len(rows) - 1))
            profile[at - 2] ^= 1
            for data in [
                catalog[: off + packed - 1],
                catalog[:off] + bytes(packed) + catalog[off + packed :],
                catalog[8:],
                bytes(descriptor),
                bytes(profile),
                b"PNGUES08" + catalog[8:],
            ]:
                guest.write_bytes(data)
                self.assertNotEqual(read().returncode, 0)
            guest.unlink()
            self.assertNotEqual(read().returncode, 0)
            guest.write_bytes(catalog)
            self.assertEqual(read().returncode, 0)
            # Packaging is reproducible even when input paths arrive in a different order.
            again = bundle(GUEST_TAG, rows[::-1], profiles[::-1])
            self.assertEqual(catalog, again)
