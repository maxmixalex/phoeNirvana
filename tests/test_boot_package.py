"""The public PC package builder and the actual handheld reader, with synthetic bytes."""

import io
import os as system
import struct
import subprocess
import tempfile
import unittest
import zipfile
from pathlib import Path
from typing import TYPE_CHECKING
from zlib import crc32

from boot_disk39 import install_manifest
from boot_layers import CM, apply, compress, digest, edits, record, recover, stream
from boot_package import PROFILE, bundle, pnos

if TYPE_CHECKING:
    from tests.model.disk_pages import compile_manager
else:
    from model.disk_pages import compile_manager


class Package(unittest.TestCase):
    def test_font_roundtrip_and_patches(self) -> None:
        os = b"arm0" * 100
        original = os[:4] + b"text" + os[8:]
        inverse = compress(record(4, b"text"))
        body = stream(os, record(4, b"font"))
        self.assertEqual(recover(body, inverse), original)
        patched = bytearray(original)
        apply(patched, edits(original, os))
        self.assertEqual(bytes(patched), os)
        with self.assertRaises(ValueError):
            apply(patched, record(len(os) - 1, b"12"))

    def test_match_by_build_and_read_split_runtime(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            run = compile_manager(root, real=True)
            folder = root / "documents/os"
            rt = root / "documents/runtime"
            folder.mkdir(parents=True)
            rt.mkdir()
            parts = io.BytesIO()
            with zipfile.ZipFile(parts, "w") as archive:
                archive.writestr("embedresources.zip", b"data" * 300000)
            manifest = install_manifest(parts.getvalue(), False, False)
            body = b"fake" * 20000
            host, prefix, suffix = b"host", b"guest", b"patches"
            header = bytearray(b"PNCZ".ljust(128, b"\0"))
            struct.pack_into("<I", header, 36, crc32(body + prefix + host + suffix))
            profiles = {CM: PROFILE.pack(2, digest(body), b"6.4.0.74 CAS")}
            (rt / "host.pnrt.tns").write_bytes(bundle(b"PNHOST01", [(CM, host, 0)]))
            (rt / "guest.pnrt.tns").write_bytes(
                bundle(b"PNGUES01", [(CM, bytes(header) + prefix + suffix, len(prefix))], profiles)
            )
            src = folder / "arbitrary.pnos.tns"
            src.write_bytes(pnos(CM, body, b"ignored", digest(body), manifest, 0))
            self.assertEqual(int(subprocess.check_output([run, root, "ok", "1one;111"])), 0)
            self.assertEqual(int(subprocess.check_output([run, root, "cx", "!"])), -1)
            src.write_bytes(pnos(CM, body, b"", digest(b"other"), manifest, 0))
            self.assertEqual(int(subprocess.check_output([run, root, "ok", "!"])), -1)

            debug_root = root / "debug"
            debug_root.mkdir()
            debug = compile_manager(debug_root, real=True, debug_allow_cas=True)
            src.write_bytes(pnos(CM, body, b"", digest(body), manifest, 0))

            def offered(executable: Path) -> bool:
                result = subprocess.run(
                    [executable, root, "cx", "1probe;1"],
                    capture_output=True,
                    check=True,
                    text=True,
                    env={**system.environ, "PN_TRACE": "1"},
                )
                return "Place a supported PNOS" not in result.stderr

            # A CM guest runtime is incompatible even in a debug build.
            self.assertFalse(offered(debug))
            # Synthetic CX binding for the same product. Only debug opts in.
            profiles[CM] = PROFILE.pack(1, digest(body), b"6.4.0.74 CAS")
            (rt / "guest.pnrt.tns").write_bytes(
                bundle(b"PNGUES01", [(CM, bytes(header) + prefix + suffix, len(prefix))], profiles)
            )
            self.assertFalse(offered(run))
            self.assertTrue(offered(debug))
