"""Failure-oriented checks of the independent logical container, host only."""
import hashlib
from array import array
import json
import os
from pathlib import Path
import random
import signal
import sqlite3
import subprocess
import sys
import tempfile
import unittest

from phoedisk import DiskError, VirtualDisk

ROOT = Path(__file__).resolve().parents[1]


class VirtualDiskTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="si2-disk-test-", dir="/tmp")
        self.root = Path(self.temp.name)
        self.path = self.root / "private.sqlite"

    def tearDown(self):
        self.temp.cleanup()

    def test_default_capacity_sparse_far_random_io_reopen(self):
        with VirtualDisk(self.path, create=True) as d:
            self.assertEqual(d.capacity_bytes, 64 * 1024 * 1024)
            self.assertLess(self.path.stat().st_size, 1 << 20)
            identity = d.image_uuid
            d.write(d.sectors - 1, b"Z" * 2048)
            d.write(0, b"A" * 2048)
            self.assertEqual(d.read(d.sectors - 1), b"Z" * 2048)
            self.assertEqual(d.read(100), bytes(2048))
            self.assertEqual(d.flush(), 2)
        with VirtualDisk(self.path, expected_uuid=identity) as d:
            self.assertEqual(d.read(0), b"A" * 2048)
            self.assertEqual(d.read(d.sectors - 1), b"Z" * 2048)
            self.assertEqual(d.generation, 2)
            self.assertLess(self.path.stat().st_size, 1 << 20)

    def test_randomized_sector_oracle_and_zero_sparsification(self):
        rng, expected = random.Random(73001), {}
        with VirtualDisk(self.path, create=True, sectors=256) as d:
            for iteration in range(90):
                lba, count = rng.randrange(252), rng.randrange(1, 5)
                if iteration % 5:
                    data = bytes(rng.randrange(256) for _ in range(count * 2048))
                    d.write_sectors(lba, data)
                    for i in range(count):
                        expected[lba+i] = data[i*2048:(i+1)*2048]
                else:
                    d.discard(lba, count)
                    for i in range(count):
                        expected.pop(lba+i, None)
                self.assertEqual(d.read_sectors(lba, count),
                                 b"".join(expected.get(lba+i, bytes(2048)) for i in range(count)))
            d.write(255, b"X" * 2048)
            d.write(255, bytes(2048))
            self.assertEqual(d.db.execute("SELECT count(*) FROM sectors WHERE lba=255").fetchone()[0], 0)
        with VirtualDisk(self.path) as d:
            for lba in range(256):
                self.assertEqual(d.read(lba), expected.get(lba, bytes(2048)))

    def test_aligned_byte_api(self):
        with VirtualDisk(self.path, create=True) as d:
            d.pwrite(b"P" * 4096, 4096)
            self.assertEqual(d.pread(4096, 4096), b"P" * 4096)
            for count, offset in [(1, 0), (2048, 1), (-2048, 0), (2048, -2048)]:
                with self.assertRaises(DiskError):
                    d.pread(count, offset)

    def test_rejects_bounds_overflow_bool_and_large_buffers(self):
        with VirtualDisk(self.path, create=True) as d:
            original = d.state()
            for lba, count in [(-1, 1), (0, 0), (0, 5), (d.sectors, 1),
                               (d.sectors-1, 2), (2**64, 1), (0, 2**64), (True, 1), (0, True)]:
                with self.assertRaises(DiskError):
                    d.read(lba, count)
            for data in [b"", b"x", bytes(10240)]:
                with self.assertRaises(DiskError):
                    d.write(0, data)
            with self.assertRaises(DiskError):
                d.discard(d.sectors-1, 2)
            self.assertEqual(d.state(), original)

    def test_typed_memoryview_cannot_bypass_byte_limit(self):
        with VirtualDisk(self.path, create=True) as d:
            acceptable = memoryview(array("I", [0x12345678]*2048))
            d.write(0, acceptable)
            self.assertEqual(d.read(0, 4), bytes(acceptable))
            oversized = memoryview(array("I", [0x12345678]*8192))
            with self.assertRaises(DiskError):
                d.write(4, oversized)
            self.assertEqual(d.generation, 1)

    def test_identity_and_capacity_mismatch_do_not_modify_file(self):
        with VirtualDisk(self.path, create=True, sectors=256):
            pass
        before = self.path.read_bytes()
        for kwargs in [{"expected_uuid": "f"*32}, {"capacity_bytes": 64*1024*1024},
                       {"sector_bytes": 512}]:
            with self.assertRaises(DiskError):
                VirtualDisk(self.path, **kwargs)
            self.assertEqual(self.path.read_bytes(), before)

    def test_create_never_overwrites_existing_input(self):
        sentinel = b"independent protected fixture" * 200
        self.path.write_bytes(sentinel)
        for create in [True, False]:
            with self.assertRaises((DiskError, sqlite3.DatabaseError, FileExistsError)):
                VirtualDisk(self.path, create=create)
            self.assertEqual(self.path.read_bytes(), sentinel)

    def test_sidecar_symlink_and_container_alias_rejected(self):
        outside = self.root / "outside.bin"
        outside.write_bytes(b"outside sentinel")
        sidecar = Path(str(self.path)+"-journal")
        sidecar.symlink_to(outside)
        with self.assertRaises(DiskError):
            VirtualDisk(self.path, create=True)
        sidecar.unlink()
        self.path.symlink_to(outside)
        with self.assertRaises(DiskError):
            VirtualDisk(self.path)
        self.path.unlink()
        os.link(outside, self.path)
        with self.assertRaises(DiskError):
            VirtualDisk(self.path)
        self.assertEqual(outside.read_bytes(), b"outside sentinel")

    def test_exclusive_writer_and_readonly_locking(self):
        with VirtualDisk(self.path, create=True):
            for readonly in [False, True]:
                with self.assertRaises(BlockingIOError):
                    VirtualDisk(self.path, readonly=readonly)
        with VirtualDisk(self.path, readonly=True):
            with VirtualDisk(self.path, readonly=True):
                pass
            with self.assertRaises(BlockingIOError):
                VirtualDisk(self.path)

    def test_readonly_volume_rejects_mutation_and_keeps_exact_bytes(self):
        with VirtualDisk(self.path, create=True) as d:
            d.write(5, b"R"*2048)
        original = self.path.read_bytes()
        with VirtualDisk(self.path, readonly=True) as d:
            self.assertEqual(d.read(5), b"R"*2048)
            for action in [lambda: d.write(5, b"X"*2048), lambda: d.discard(5, 1)]:
                with self.assertRaises(DiskError):
                    action()
            self.assertEqual(d.sync(), 1)
        self.assertEqual(self.path.read_bytes(), original)

    def make_lower(self):
        path = self.root / "readonly-resource.bin"
        data = bytes((i*37 + (i >> 8)) & 255 for i in range(32768))
        path.write_bytes(data)
        return path, data, hashlib.sha256(data).hexdigest()

    def test_immutable_lower_cow_and_discard_do_not_resurrect_lower(self):
        lower, original, digest = self.make_lower()
        options = dict(base=lower, base_sha256=digest)
        with VirtualDisk(self.path, create=True, sectors=16, **options) as d:
            self.assertEqual(d.read(0), original[:2048])
            d.write(1, b"W"*2048)
            d.discard(2, 2)
            self.assertEqual(d.read(2, 2), bytes(4096))
            d.flush()
        with VirtualDisk(self.path, **options) as d:
            self.assertEqual(d.read(1), b"W"*2048)
            self.assertEqual(d.read(2, 2), bytes(4096))
            self.assertEqual(d.read(4), original[8192:10240])
        self.assertEqual(lower.read_bytes(), original)
        with self.assertRaises(DiskError):
            VirtualDisk(self.path)

    def test_lower_modification_detected_before_acknowledging_read(self):
        lower, original, digest = self.make_lower()
        d = VirtualDisk(self.path, create=True, sectors=16, base=lower, base_sha256=digest)
        try:
            with lower.open("r+b") as f:
                f.write(b"!")
            with self.assertRaises(DiskError):
                d.read(0)
            self.assertTrue(d.poisoned)
        finally:
            d.close(verify=False)

    def test_replaced_container_path_is_rejected(self):
        with VirtualDisk(self.path, create=True) as d:
            d.write(0, b"O"*2048)
            self.path.rename(self.root/"original.sqlite")
            self.path.write_bytes(b"replacement")
            with self.assertRaises(DiskError):
                d.read(0)
            self.assertTrue(d.poisoned)
            self.assertEqual(self.path.read_bytes(), b"replacement")

    def test_unknown_schema_metadata_and_corrupted_sector_rejected(self):
        mutations = ["PRAGMA user_version=2", "CREATE TABLE unexpected(x)",
                     "UPDATE meta SET value='-1' WHERE key='generation'",
                     "UPDATE meta SET value='broken' WHERE key='uuid'",
                     "UPDATE sectors SET data=zeroblob(2048)"]
        for index, mutation in enumerate(mutations):
            with self.subTest(mutation=mutation):
                path = self.root/f"corrupt-{index}.sqlite"
                with VirtualDisk(path, create=True) as d:
                    d.write(0, b"C"*2048)
                with sqlite3.connect(path) as db:
                    db.execute(mutation)
                with self.assertRaises((DiskError, sqlite3.DatabaseError)):
                    VirtualDisk(path)

    def test_truncated_header_or_page_rejected(self):
        for length in [0, 15, 100, 4096, 9000]:
            path = self.root/f"short-{length}.sqlite"
            with VirtualDisk(path, create=True) as d:
                d.write(2, b"S"*2048)
            with path.open("r+b") as f:
                f.truncate(length)
            with self.assertRaises((DiskError, sqlite3.DatabaseError)):
                VirtualDisk(path)

    def test_exception_before_commit_rolls_back_after_commit_is_ambiguous(self):
        for event, expected in [("before_commit", b"A"), ("after_commit", b"B")]:
            path = self.root/f"{event}.sqlite"
            with VirtualDisk(path, create=True) as d:
                d.write(0, b"A"*2048)
            def fail(name):
                if name == event:
                    raise OSError("injected acknowledgement loss")
            with VirtualDisk(path, phase=fail) as d:
                with self.assertRaises(OSError):
                    d.write(0, b"B"*2048)
                self.assertTrue(d.poisoned)
                with self.assertRaises(DiskError):
                    d.read(0)
            with VirtualDisk(path) as d:
                self.assertEqual(d.read(0), expected*2048)

    def test_process_sigkill_around_durability_boundary(self):
        code = '''
import os,signal,sys
from phoedisk import VirtualDisk
def cut(event):
    if event == sys.argv[2]:
        os.kill(os.getpid(), signal.SIGKILL)
with VirtualDisk(sys.argv[1], phase=cut) as d:
    d.write(3,b"B"*8192)
    d.flush()
raise SystemExit(99)
'''
        for event, committed in [("before_begin", False), ("before_commit", False),
                                 ("after_commit", True), ("before_flush", True), ("after_flush", True)]:
            with self.subTest(event=event):
                path = self.root/f"kill-{event}.sqlite"
                with VirtualDisk(path, create=True) as d:
                    d.write(3, b"A"*8192)
                    identity = d.image_uuid
                env = dict(os.environ, PYTHONPATH=str(ROOT/"host"), PYTHONDONTWRITEBYTECODE="1")
                process = subprocess.run([sys.executable, "-c", code, str(path), event], env=env,
                                         capture_output=True, timeout=15)
                self.assertEqual(process.returncode, -signal.SIGKILL, process.stderr.decode())
                with VirtualDisk(path, expected_uuid=identity) as d:
                    self.assertEqual(d.read(3, 4), (b"B" if committed else b"A")*8192)
                    self.assertEqual(d.generation, 2 if committed else 1)
                    self.assertEqual(d.read(2), bytes(2048))
                    self.assertEqual(d.read(7), bytes(2048))

    def test_failed_flush_faults_session_and_never_claims_success(self):
        with VirtualDisk(self.path, create=True) as d:
            d.write(0, b"D"*2048)
        def fail(event):
            if event == "before_flush":
                raise OSError("injected host barrier failure")
        with VirtualDisk(self.path, phase=fail) as d:
            with self.assertRaises(OSError):
                d.flush()
            self.assertTrue(d.poisoned)
            with self.assertRaises(DiskError):
                d.write(1, b"N"*2048)
        with VirtualDisk(self.path) as d:
            self.assertEqual(d.read(0), b"D"*2048)

    def test_cache_and_trace_remain_bounded(self):
        with VirtualDisk(self.path, create=True) as d:
            for _ in range(1000):
                d.read(100)
            self.assertEqual(len(d.trace), 64)
            self.assertEqual(d.db.execute("PRAGMA cache_size").fetchone()[0], -256)
            self.assertEqual(d.db.execute("PRAGMA mmap_size").fetchone()[0], 0)
            self.assertEqual(d.counts["read"], 1000)


if __name__ == "__main__":
    unittest.main()
