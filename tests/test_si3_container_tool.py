"""Host file workflows run the actual C core and CLI, using disposable files."""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import time
import unittest
import zlib

ROOT = Path(__file__).resolve().parents[1]
UUID = "5133030405060708090a0b0c0d0e0f10"
NEW_UUID = "7133030405060708090a0b0c0d0e0f10"


class ContainerToolTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        compiler = os.environ.get("CC") or shutil.which("cc") or shutil.which("gcc")
        if not compiler:
            raise RuntimeError("A host C compiler is required")
        cls.build = tempfile.TemporaryDirectory(prefix="si3-file-build-")
        cls.addClassCleanup(cls.build.cleanup)
        cls.executable = Path(cls.build.name) / "pnst-file"
        cls.command = [compiler, "-std=c11", "-O2", "-g", "-Wall", "-Wextra", "-Werror",
                       "-pedantic", "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
                       "-I", str(ROOT / "src/stock_container"),
                       str(ROOT / "src/stock_container/pnsc_transaction.c"),
                       str(ROOT / "tools/pnst_file.c"), "-o", str(cls.executable)]
        subprocess.run(cls.command, check=True, capture_output=True, text=True)
        cls.results = []

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="si3-file-test-")
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name)
        self.env = dict(os.environ, ASAN_OPTIONS="detect_leaks=0:abort_on_error=1",
                        UBSAN_OPTIONS="halt_on_error=1:print_stacktrace=1")

    def call(self, *args, success=True):
        start = time.monotonic()
        result = subprocess.run([str(self.executable), *map(str, args)], env=self.env,
                                capture_output=True, text=True, timeout=30)
        self.results.append(dict(arguments=list(map(str, args)), exit_code=result.returncode,
                                 expected_success=success, stdout=result.stdout, stderr=result.stderr,
                                 seconds=round(time.monotonic() - start, 6)))
        if success:
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            return json.loads(result.stdout)
        self.assertIn(result.returncode, (1, 2), result.stdout + result.stderr)
        self.assertNotIn("AddressSanitizer", result.stderr)
        self.assertNotIn("runtime error:", result.stderr)
        return result

    def test_create_write_exact_retry_and_export(self):
        target = self.path / "disk.pnst"
        data = self.path / "payload.bin"
        data.write_bytes(bytes(range(256)) * 16)
        created = self.call("create", target, 5, UUID)
        self.assertEqual(created["file_bytes"], 22528 + 5 * 2048)
        self.assertEqual(target.stat().st_size, created["file_bytes"])
        written = self.call("write", target, 17, 1, data)
        self.assertEqual(written["last_txid"], 17)
        self.assertEqual(self.call("write", target, 17, 1, data)["result"], 1)
        before = target.read_bytes()
        data.write_bytes(b"X" * 4096)
        self.call("write", target, 17, 1, data, success=False)
        self.assertEqual(target.read_bytes(), before)
        self.call("write", target, 16, 1, data, success=False)
        self.call("write", target, 18, 4, data, success=False)
        self.call("recover", target, NEW_UUID, success=False)
        self.assertEqual(target.read_bytes(), before)
        self.assertEqual(self.call("recover", target, UUID)["last_txid"], 17)
        raw = self.path / "logical.bin"
        self.call("export", target, raw)
        self.assertEqual(raw.read_bytes(), bytes(2048) + bytes(range(256)) * 16 + bytes(4096))
        self.call("export", target, raw, success=False)
        self.assertFalse(list(self.path.glob("*.tmp-*")))

    def test_raw_import_and_grow_preserve_every_logical_byte(self):
        raw = self.path / "input.bin"
        raw.write_bytes(bytes((n * 31 + 7) % 256 for n in range(5 * 2048)))
        target = self.path / "disk.pnst"
        created = self.call("create", target, 5, UUID, raw)
        # Strict creation primes the second slot with ordinary zero-sector
        # transaction 1, followed by two data-import transactions.
        self.assertEqual(created["last_txid"], 3)
        source_hash = hashlib.sha256(target.read_bytes()).hexdigest()
        larger = self.path / "larger.pnst"
        grown = self.call("grow", target, larger, 9, NEW_UUID)
        self.assertEqual(grown["sectors"], 9)
        self.assertEqual(grown["capacity_scope"], "container_only")
        self.assertFalse(grown["inner_reliance_resize_verified"])
        self.assertEqual(hashlib.sha256(target.read_bytes()).hexdigest(), source_hash)
        exported = self.path / "grown.bin"
        self.call("export", larger, exported)
        self.assertEqual(exported.read_bytes(), raw.read_bytes() + bytes(4 * 2048))
        self.call("grow", target, self.path / "shrink.pnst", 4, NEW_UUID, success=False)
        self.call("grow", target, self.path / "same-id.pnst", 9, UUID, success=False)
        self.assertFalse((self.path / "shrink.pnst").exists())

    def test_acknowledged_descriptor_damage_never_modifies_source(self):
        target = self.path / 'disk.pnst'
        payload = self.path / 'payload.bin'
        self.call('create', target, 5, UUID)
        payload.write_bytes(b'A' * 4096)
        self.call('write', target, 10, 1, payload)
        payload.write_bytes(b'B' * 4096)
        self.call('write', target, 20, 1, payload)
        acknowledged = target.read_bytes()
        self.assertEqual(acknowledged[22528 + 2048:22528 + 6144], b'B' * 4096)
        for slot in (0, 1):
            for zero in (False, True):
                damaged = bytearray(acknowledged)
                offset = 2048 + slot * 10240
                if zero:
                    damaged[offset:offset + 2048] = bytes(2048)
                else:
                    damaged[offset] ^= 1
                target.write_bytes(damaged)
                for repeat in range(2):
                    result = self.call('recover', target, UUID, success=False)
                    self.assertIn('-4003', result.stdout + result.stderr)
                    self.assertEqual(target.read_bytes(), damaged)
                    self.call('write', target, 30, 1, payload, success=False)
                    self.assertEqual(target.read_bytes(), damaged)

    def test_format2_migration_validates_header_and_preserves_source(self):
        raw = bytes((n * 17 + 13) % 256 for n in range(5 * 2048))
        header = bytearray(2048)
        header[:8] = b"PNSCDSK2"
        struct.pack_into("<6I", header, 8, 2, 64, 2048, 2048, 5, 7)
        header[32:48] = bytes.fromhex(UUID)
        struct.pack_into("<I", header, 56, zlib.crc32(header[:64]))
        old = self.path / "format2.bin"
        old.write_bytes(header + raw)
        before = old.read_bytes()
        target = self.path / "converted.pnst"
        migrated = self.call("migrate2", old, target)
        self.assertEqual(migrated["uuid"], UUID)
        self.assertEqual(old.read_bytes(), before)
        exported = self.path / "converted.bin"
        self.call("export", target, exported)
        self.assertEqual(exported.read_bytes(), raw)
        header[32] ^= 1
        old.write_bytes(header + raw)
        bad = self.path / "bad.pnst"
        self.call("migrate2", old, bad, success=False)
        self.assertFalse(bad.exists())

    def test_capacity_identity_locks_and_no_overwrite(self):
        capacity = self.call("capacity", 15555)
        self.assertEqual(capacity["file_bytes"], 22528 + 15555 * 2048)
        maximum = capacity["max_sectors"]
        self.assertLessEqual(self.call("capacity", maximum)["file_bytes"], 0x7fffffff)
        for invalid in (0, -1, maximum + 1, "1x", "18446744073709551616"):
            self.call("capacity", invalid, success=False)
        target = self.path / "protected.pnst"
        target.write_bytes(b"unchanged")
        self.call("create", target, 1, UUID, success=False)
        self.assertEqual(target.read_bytes(), b"unchanged")
        alias = self.path / "alias.pnst"
        alias.symlink_to(target)
        self.call("recover", alias, success=False)
        self.call("create", alias, 1, UUID, success=False)
        self.assertEqual(target.read_bytes(), b"unchanged")
        fresh = self.path / "fresh.pnst"
        self.call("create", fresh, 1, "0" * 32, success=False)
        self.call("create", fresh, 1, UUID, target, success=False)
        self.assertFalse(fresh.exists())
        self.call("create", fresh, 1, UUID)
        with fresh.open("rb") as locked:
            fcntl.flock(locked, fcntl.LOCK_EX)
            self.call("recover", fresh, success=False)
        self.call("recover", fresh)
        self.assertFalse(list(self.path.glob("*.tmp-*")))

    @classmethod
    def tearDownClass(cls):
        if output := os.environ.get("PNST_FILE_TEST_REPORT"):
            paths = [ROOT / "src/stock_container/pnsc_transaction.c",
                     ROOT / "src/stock_container/pnsc_transaction.h", ROOT / "tools/pnst_file.c",
                     ROOT / "tools/si3_container.py", Path(__file__)]
            report = dict(schema="si3-host-file-tool-tests/1", compiler_command=cls.command,
                          runs=cls.results, sanitizers=["address", "undefined"], leak_detection=False,
                          original_rel_filesystem_execution=False, physical_execution=False,
                          source_sha256={str(p.relative_to(ROOT)):
                                         hashlib.sha256(p.read_bytes()).hexdigest() for p in paths})
            Path(output).write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    unittest.main()
