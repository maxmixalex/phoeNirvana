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
    ENTRY,
    FILE_LIMIT,
    GUEST_TAG,
    HOST_TAG,
    LINK,
    PROFILE,
    SPANS,
    bundle,
    pnos,
    read_module,
    release_catalog,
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
            large = bundle(GUEST_TAG, rows, profiles)
            catalog, modules = release_catalog(large)
            self.assertGreater(len(large), FILE_LIMIT)
            self.assertLessEqual(len(catalog), FILE_LIMIT)
            self.assertEqual(set(modules), {f"5.{i}.pnrt.tns" for i in range(9)})
            self.assertTrue(all(len(part) <= FILE_LIMIT for part in modules.values()))
            guest = runtime / "guest.pnrt.tns"
            guest.write_bytes(catalog)
            adapters = runtime / "guests"
            adapters.mkdir()
            for filename, part in modules.items():
                (adapters / filename).write_bytes(part)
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
                        module=read_module(runtime, catalog, key, digest(payload)),
                    ),
                    (host, body, cut),
                )
                src.write_bytes(pnos(key, payload, b"ignored", digest(payload), b"files", 0))
                result = read()
                self.assertEqual(result.returncode, 0, i)
                self.assertIn(b"catalog 36 seeks 0 ", result.stderr)
                self.assertTrue(images[i] == result.stdout)
            # A missing unrelated release cannot break the selected OS.
            (adapters / "5.1.pnrt.tns").unlink()
            self.assertEqual(read().returncode, 0)
            side = adapters / "5.8.pnrt.tns"
            original = side.read_bytes()
            _, pos, _, _ = ENTRY.unpack_from(original, 8 + ENTRY.size * 3)
            _, _, off, packed = LINK.unpack_from(original, pos + 128 + SPANS.size)
            self.assertGreater(packed, 0)
            for data in [
                original[: off + packed - 1],
                original[:off] + bytes(packed) + original[off + packed :],
                original[8:],
                modules["5.4.pnrt.tns"],
            ]:
                side.write_bytes(data)
                self.assertNotEqual(read().returncode, 0)
            side.unlink()
            self.assertNotEqual(read().returncode, 0)
            side.write_bytes(original)
            self.assertEqual(read().returncode, 0)
            # Release files are determined by version, not directory order.
            again = release_catalog(bundle(GUEST_TAG, rows[::-1], profiles[::-1]))
            self.assertEqual((catalog, modules), again)
            more = release_catalog(bundle(GUEST_TAG, rows[:-4], profiles[:-4]))
            self.assertEqual({k: v for k, v in modules.items() if k != "5.8.pnrt.tns"}, more[1])
