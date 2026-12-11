#!/usr/bin/env python3
"""Host-only callback tests. Synthetic tiny source; no ARM or original inputs."""
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import si2_stock31_backend as lower
from si2_stock31_backend import BackendError, Stock31Backend, VirtualDisk


def sha(path):
    with Path(path).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


class BackendTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="si2-stock31-host-")
        self.root = Path(self.tmp.name)
        self.source = self.root / "source.sqlite"
        with VirtualDisk(self.source, create=True, sectors=16) as disk:
            disk.write(0, bytes(range(256)) * 8)
            state = disk.state()
        self.pin = dict(state, path=str(self.source), bytes=self.source.stat().st_size,
                        sha256=sha(self.source))
        self.patcher = patch.object(lower, "SOURCE", self.pin)
        self.patcher.start()
        self.child = self.root / "child.sqlite"

    def tearDown(self):
        self.patcher.stop()
        self.tmp.cleanup()

    def test_copy_gate_bounded_write_sync_and_readonly_reopen(self):
        sentinel = self.root / "outside.bin"
        sentinel.write_bytes(b"outside must remain unchanged")
        disk = Stock31Backend(self.child)
        self.assertNotEqual(os.stat(self.child).st_ino, os.stat(self.source).st_ino)
        self.assertEqual(sha(self.child), self.pin["sha256"])
        with self.assertRaisesRegex(BackendError, "mutation gate"):
            disk.write(1, b"x" * 2048)
        self.assertEqual(disk.generation, self.pin["generation"])
        self.assertEqual(sha(self.child), self.pin["sha256"])
        disk.enable_mutations("explicit synthetic workload")
        payload = b"a" * 8192
        self.assertEqual(disk.write(12, payload), self.pin["generation"] + 1)
        self.assertEqual(disk.read(12, 4), payload)
        self.assertEqual(disk.sync(), self.pin["generation"] + 1)
        done = disk.finish()
        self.assertTrue(done["ok"])
        self.assertTrue(done["source_unchanged"])
        self.assertEqual(done["attempts"], {"read": 1, "write": 2, "sync": 1})
        self.assertEqual(done["acknowledged_counts"], {"read": 1, "write": 1, "sync": 1})
        self.assertEqual(sentinel.read_bytes(), b"outside must remain unchanged")
        fresh = Stock31Backend.open_verified(self.child, expected_sha256=done["child_sha256"])
        self.assertEqual(fresh.read(12, 4), payload)
        fresh.sync()
        with self.assertRaisesRegex(BackendError, "readonly"):
            fresh.enable_mutations("must fail")
        with self.assertRaisesRegex(BackendError, "mutation gate"):
            fresh.write(0, payload)
        reopened = fresh.finish()
        self.assertTrue(reopened["ok"])
        self.assertEqual(reopened["child_sha256"], done["child_sha256"])
        self.assertEqual(reopened["child_state"], done["child_state"])
        rows = [json.loads(line) for line in Path(done["trace"]).read_text().splitlines()]
        self.assertEqual([row["seq"] for row in rows], list(range(1, len(rows)+1)))
        writes = [row for row in rows if row["event"] == "success" and row.get("op") == "write"]
        self.assertEqual(writes[0]["sha256"], hashlib.sha256(payload).hexdigest())

    def test_existing_child_never_overwritten(self):
        self.child.write_bytes(b"existing child")
        with self.assertRaises(FileExistsError):
            Stock31Backend(self.child)
        self.assertEqual(self.child.read_bytes(), b"existing child")
        self.assertEqual(sha(self.source), self.pin["sha256"])

    def test_source_hash_mismatch_rejected_before_copy(self):
        with patch.object(lower, "SOURCE", dict(self.pin, sha256="0" * 64)):
            with self.assertRaisesRegex(BackendError, "source identity"):
                Stock31Backend(self.child)
        self.assertFalse(self.child.exists())

    def test_child_symlink_rejected_without_target_change(self):
        target = self.root / "target"
        target.write_bytes(b"do not touch")
        self.child.symlink_to(target)
        with self.assertRaises(FileExistsError):
            Stock31Backend(self.child)
        self.assertEqual(target.read_bytes(), b"do not touch")

    def test_bad_read_ranges_fault_without_mutation(self):
        for index, (lba, count) in enumerate(((-1, 1), (0, 0), (0, 5), (16, 1),
                                              (15, 2), (True, 1), (1, True))):
            with self.subTest(lba=lba, count=count):
                disk = Stock31Backend(self.root / f"range-{index}.sqlite")
                with self.assertRaises(BackendError):
                    disk.read(lba, count)
                with self.assertRaisesRegex(BackendError, "faulted"):
                    disk.read(0)
                done = disk.finish()
                self.assertFalse(done["ok"])
                self.assertEqual(done["child_sha256"], self.pin["sha256"])
                self.assertTrue(done["source_unchanged"])

    def test_invalid_write_lengths_fail_closed(self):
        for index, payload in enumerate((b"", b"x", b"x" * 10240, None)):
            with self.subTest(index=index):
                disk = Stock31Backend(self.root / f"size-{index}.sqlite")
                disk.enable_mutations("invalid input test")
                with self.assertRaises(BackendError):
                    disk.write(0, payload)
                self.assertFalse(disk.finish()["ok"])
                self.assertEqual(sha(self.source), self.pin["sha256"])

    def test_precommit_and_postcommit_failure_outcomes(self):
        for phase, committed in (("before_begin", False), ("before_commit", False),
                                  ("after_commit", True)):
            with self.subTest(phase=phase):
                disk = Stock31Backend(self.root / (phase + ".sqlite"))
                disk.enable_mutations("durable boundary injection")
                disk.arm_failure(phase)
                with self.assertRaisesRegex(BackendError, "injected failure"):
                    disk.write(7, b"z" * 2048)
                with self.assertRaisesRegex(BackendError, "faulted"):
                    disk.write(7, b"z" * 2048)
                done = disk.finish()
                self.assertFalse(done["ok"])
                self.assertTrue(done["source_unchanged"])
                self.assertNotIn("write", done["acknowledged_counts"])
                self.assertEqual(done["last_acknowledged_generation"], self.pin["generation"])
                self.assertEqual(done["child_state"]["generation"], self.pin["generation"] + committed)
                with VirtualDisk(done["child"], readonly=True, sectors=16) as check:
                    self.assertEqual(check.read(7), (b"z" if committed else b"\0") * 2048)

    def test_flush_failure_preserves_already_acknowledged_write(self):
        for phase in ("before_flush", "after_flush"):
            with self.subTest(phase=phase):
                disk = Stock31Backend(self.root / (phase + ".sqlite"))
                disk.enable_mutations("flush failure test")
                disk.write(3, b"f" * 2048)
                disk.arm_failure(phase)
                with self.assertRaisesRegex(BackendError, "injected failure"):
                    disk.sync()
                done = disk.finish()
                self.assertFalse(done["ok"])
                self.assertEqual(done["acknowledged_counts"], {"write": 1})
                self.assertEqual(done["child_state"]["generation"], self.pin["generation"] + 1)
                self.assertTrue(done["source_unchanged"])

    def test_readonly_reopen_requires_exact_hash(self):
        original = Stock31Backend(self.child).finish()
        with self.assertRaisesRegex(BackendError, "child SHA-256"):
            Stock31Backend.open_verified(self.child, expected_sha256="0" * 64)
        self.assertEqual(sha(self.child), original["child_sha256"])
        with self.assertRaisesRegex(BackendError, "read-only"):
            Stock31Backend.open_verified(self.child, expected_sha256=original["child_sha256"], readonly=False)

    def test_existing_trace_does_not_modify_child_or_trace(self):
        trace = self.root / "already.trace"
        trace.write_bytes(b"old trace")
        with self.assertRaises(FileExistsError):
            Stock31Backend(self.child, trace_path=trace)
        self.assertFalse(self.child.exists())
        self.assertEqual(trace.read_bytes(), b"old trace")


if __name__ == "__main__":
    unittest.main(verbosity=2)
