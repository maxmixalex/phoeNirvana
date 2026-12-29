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
    compact_catalog,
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
            profile = PROFILE.pack(2, digest(payload), b"fixture CAS")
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
                rows.append((CM + i, bytes(header) + prefix + suffix, len(prefix)))
                images.append(bytes(header) + stream)
            hosts = bundle(HOST_TAG, [(2, host, 0)])
            (runtime / "host.pnrt.tns").write_bytes(hosts)
            large = bundle(GUEST_TAG, rows, [profile] * len(rows))
            catalog, links = compact_catalog(large)
            self.assertGreater(len(large), FILE_LIMIT)
            self.assertLessEqual(len(catalog), FILE_LIMIT)
            self.assertGreater(len(links), FILE_LIMIT)
            self.assertLess(len(links), FILE_LIMIT * 2)
            guest = runtime / "guest.pnrt.tns"
            side = runtime / "links.pnrt.tns"
            guest.write_bytes(catalog)
            side.write_bytes(links[:FILE_LIMIT])
            bank = runtime / "link2.pnrt.tns"
            bank.write_bytes(links[FILE_LIMIT:])
            src = systems / "fixture.pnos.tns"

            def read() -> subprocess.CompletedProcess[bytes]:
                return subprocess.run([exe, "17", systems, src], capture_output=True, check=False)

            for i, (key, body, cut) in enumerate(rows):
                self.assertEqual(
                    resolve_runtime(hosts, catalog, key, digest(payload), 2, links=links),
                    (host, body, cut),
                )
                src.write_bytes(pnos(key, payload, b"ignored", digest(payload), b"files", 0))
                result = read()
                self.assertEqual(result.returncode, 0, i)
                self.assertIn(b"catalog 36 seeks 0 ", result.stderr)
                self.assertTrue(images[i] == result.stdout)
            # A future catalog expansion does not require a new executable.
            bank.rename(runtime / "missing")
            self.assertNotEqual(read().returncode, 0)
            (runtime / "missing").rename(bank)
            links = links[:FILE_LIMIT]
            # Corrupt only the chosen binding. Every failed read stops before handoff.
            for i in range(len(rows)):
                _, pos, _, _ = ENTRY.unpack_from(catalog, 8 + ENTRY.size * i)
                _, _, off, packed = LINK.unpack_from(catalog, pos + 128 + SPANS.size)
                if packed:
                    break
            self.assertGreater(packed, 0)
            src.write_bytes(pnos(CM + i, payload, b"", digest(payload), b"files", 0))
            for data in [
                links[: off + packed - 1],
                links[:off] + bytes(packed) + links[off + packed :],
                links[8:],
            ]:
                side.write_bytes(data)
                self.assertNotEqual(read().returncode, 0)
            side.unlink()
            self.assertNotEqual(read().returncode, 0)
            side.write_bytes(links)
            self.assertEqual(read().returncode, 0)
