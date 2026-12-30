"""Check the shared minor package for distinct Exact, numeric and CAS bindings."""

import struct
import tempfile
import unittest
from pathlib import Path

from boot_layers import digest
from boot_package import (
    GUEST_TAG,
    HOST_TAG,
    PROFILE,
    bundle,
    read_module,
    release_catalog,
    resolve_runtime,
)
from guest_about import PNUI
from guest_ndless import R2023, UNAVAILABLE, bind_ndless, phase_offset, profile_label, sdk_slot


class ReleaseEditions(unittest.TestCase):
    def test_minor_adapters(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "guests").mkdir()
            host = bundle(HOST_TAG, [(1, b"x", 0), (2, b"y", 0)])
            rows = []
            profiles = []
            expected = []
            for edition, kind in ((0x1D, "Non-CAS"), (0x1F, "Exact"), (0x1E, "CAS")):
                for number in (257, 259):
                    release = f"5.4.0.{number}"
                    key = (edition << 24) | number
                    raw = digest(f"{release} {kind}".encode())
                    for family in (1, 2):
                        label = profile_label(release, edition == 0x1E, exact=edition == 0x1F)
                        self.assertEqual(label.partition(b"\0")[0].decode(), f"{release} {kind}")
                        self.assertEqual(label[26], 1)
                        profiles.append(PROFILE.pack(family, raw, label))
                        body = bytes(128) + b"test" + bytes([family]) + raw
                        rows.append((key, body, 4))
                        expected.append((key, raw, family, body))
            catalog, modules = release_catalog(bundle(GUEST_TAG, rows, profiles))
            self.assertEqual(list(modules), ["5.4.pnrt.tns"])
            for file, part in modules.items():
                (root / "guests" / file).write_bytes(part)
            for key, raw, family, body in expected:
                data = read_module(root, catalog, key, raw)
                self.assertEqual(
                    resolve_runtime(host, catalog, key, raw, family, module=data)[1], body
                )
                with self.assertRaises(ValueError):
                    resolve_runtime(host, catalog, key ^ 2, raw, family, module=data)

    def test_exact_sdk(self) -> None:
        for cx in (False, True):
            image = bytearray(0x1800000)
            struct.pack_into("<8sI", image, PNUI[cx] - 0x10000000, b"PNUI\x02", 0x116D5000)
            for version, (_, entries) in R2023.items():
                for index, entry in enumerate(entries):
                    struct.pack_into("<I", image, 32, entry)
                    if index == sdk_slot(0x1F):
                        bind_ndless(image, cx, version, False, exact=True)
                    else:
                        with self.assertRaises(ValueError):
                            bind_ndless(image, cx, version, False, exact=True)
            bind_ndless(image, cx, "5.4.0.257", False, exact=True)
            self.assertEqual(
                struct.unpack_from("<I", image, phase_offset(image, cx))[0], UNAVAILABLE
            )
