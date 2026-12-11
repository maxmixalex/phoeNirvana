import hashlib
import multiprocessing
import os
from pathlib import Path
import tempfile
import unittest

from phoenand import Geometry, NandError, VirtualNand
from phoenand.protocol import ERASE, PROGRAM, request, decode_reply
from phoenand.recovery import restore_virtual_model


def die_during_recovery(database, backup, digest, image_id, point):
    with VirtualNand(database, geometry=Geometry(blocks=3), max_live_pages=192, base=backup, base_sha256=digest) as store:
        def event(kind, block, page):
            if kind == point:
                os._exit(77)
        restore_virtual_model(store, backup, backup_sha256=digest, image_id=image_id, event=event)


class RecoveryTests(unittest.TestCase):
    def fixture(self, folder):
        g = Geometry(blocks=3)
        backup = Path(folder) / "backup.raw"
        # Preserve all three bad-marker positions; data+other OOB are nontrivial.
        raw = bytearray(b"\xff" * g.raw_bytes)
        for page in range(g.pages):
            start = page * g.page_bytes
            raw[start:start+2048] = bytes((page*17 + i*29 + (i>>8)) & 255 for i in range(2048))
            raw[start+2049:start+2112] = bytes((page+i*11)&255 for i in range(63))
        backup.write_bytes(raw)
        digest = hashlib.sha256(raw).hexdigest()
        database = Path(folder) / "target.sqlite"
        with VirtualNand(database, geometry=g, max_live_pages=192, base=backup, base_sha256=digest, create=True) as store:
            image_id = store.image_uuid
            ticket = b"recovery-damage!"
            for sequence, block in enumerate((0, 2), 1):
                frame = request(ERASE, sequence, ticket, image_id=bytes.fromhex(image_id), page=block*64)
                self.assertEqual(decode_reply(store.exchange(frame, ticket=ticket), frame).result, 0)
        return database, backup, digest, image_id

    def test_process_loss_restarts_incomplete_block_and_compares_all_oob(self):
        for point in ("before_erase", "after_erase", "after_program", "block_verified"):
            with self.subTest(point=point), tempfile.TemporaryDirectory() as folder:
                database, backup, digest, image_id = self.fixture(folder)
                child = multiprocessing.get_context("fork").Process(
                    target=die_during_recovery, args=(database, backup, digest, image_id, point))
                child.start(); child.join(15)
                self.assertEqual(child.exitcode, 77)
                with VirtualNand(database, geometry=Geometry(blocks=3), max_live_pages=192, base=backup, base_sha256=digest) as store:
                    result = restore_virtual_model(store, backup, backup_sha256=digest, image_id=image_id)
                    self.assertEqual(result["final_sha256"], digest)
                    self.assertEqual(result["pages_compared"], 192)
                    repeated = restore_virtual_model(store, backup, backup_sha256=digest, image_id=image_id)
                    self.assertEqual(repeated["successful_mutations"], 0)

    def test_wrong_identity_or_preimage_refuses_before_mutation(self):
        with tempfile.TemporaryDirectory() as folder:
            database, backup, digest, image_id = self.fixture(folder)
            with VirtualNand(database, geometry=Geometry(blocks=3), max_live_pages=192, base=backup, base_sha256=digest) as store:
                generation = store.generation
                for wrong_hash, wrong_id in (("0"*64, image_id), (digest, "0"*32)):
                    with self.assertRaises(NandError):
                        restore_virtual_model(store, backup, backup_sha256=wrong_hash, image_id=wrong_id)
                    self.assertEqual(store.generation, generation)

    def test_bad_marker_late_in_plan_rejects_before_any_repair(self):
        with tempfile.TemporaryDirectory() as folder:
            database, backup, digest, image_id = self.fixture(folder)
            with VirtualNand(database, geometry=Geometry(blocks=3), max_live_pages=192,
                             base=backup, base_sha256=digest) as store:
                ticket = b"bad-marker-test!"
                raw = request(PROGRAM, 1, ticket, image_id=bytes.fromhex(image_id),
                              page=128, column=2048, length=1, payload=b"\0")
                self.assertEqual(decode_reply(store.exchange(raw, ticket=ticket), raw).result, 0)
                generation = store.generation
                with self.assertRaisesRegex(NandError, "unknown/bad marker"):
                    restore_virtual_model(store, backup, backup_sha256=digest, image_id=image_id)
                self.assertEqual(store.generation, generation)
                self.assertEqual(store.read(0), store.ff)


if __name__ == "__main__":
    unittest.main()
