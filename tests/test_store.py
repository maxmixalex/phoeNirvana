"""Failure-oriented tests for actual durable COW + protocol implementation."""
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest

from phoenand import Geometry, NandError, VirtualNand
from phoenand.protocol import (READ, PROGRAM, ERASE, SYNC, RESET, STATUS,
                               request, decode_reply)

TICKET = bytes.fromhex("00112233445566778899aabbccddeeff")
GEOM = Geometry(blocks=4)


class StoreTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.base = self.root / "physical-evidence.raw"
        data = bytearray(b"\xff" * GEOM.raw_bytes)
        # Nonperiodic and deliberately distinct main/OOB fixture.
        data[0:2112] = bytes((i * 29 + (i >> 8) * 37) & 255 for i in range(2112))
        self.base.write_bytes(data)
        self.sha = hashlib.sha256(data).hexdigest()
        self.dbpath = self.root / "virtual.sqlite"
        self.db = self.open(create=True)
        self.seq = 0

    def open(self, create=False, **extra):
        return VirtualNand(self.dbpath, geometry=GEOM, base=self.base,
                           base_sha256=self.sha, create=create,
                           max_live_pages=GEOM.pages, **extra)

    def tearDown(self):
        self.db.close()
        self.assertEqual(hashlib.sha256(self.base.read_bytes()).hexdigest(), self.sha)
        self.temp.cleanup()

    def req(self, *args, **kwargs):
        return request(*args, image_id=bytes.fromhex(self.db.image_uuid), **kwargs)

    def runop(self, opcode, **kw):
        self.seq += 1
        raw = self.req(opcode, self.seq, TICKET, **kw)
        return decode_reply(self.db.exchange(raw, ticket=TICKET), raw)

    def test_main_oob_program_and_erase_isolated_and_persistent(self):
        before = self.db.read(0)
        self.assertEqual(self.runop(PROGRAM, page=1, length=3, payload=b"\xa5\x55\xff").result, 0)
        self.assertEqual(self.runop(PROGRAM, page=1, column=2048, length=3,
                                    payload=b"\x12\x34\x56").generation, 2)
        self.assertEqual(self.runop(PROGRAM, page=1, length=3, payload=b"\xff\xff\xff").result, 0)
        self.assertEqual(self.db.read(1, 0, 3), b"\xa5\x55\xff")
        self.assertEqual(self.db.read(1, 2048, 3), b"\x12\x34\x56")
        self.db.close(); self.db = self.open()
        self.assertEqual(self.db.read(1, 2048, 3), b"\x12\x34\x56")
        self.assertEqual(self.db.read(0), before)
        self.assertEqual(self.runop(ERASE, page=0).result, 0)
        self.assertEqual(self.db.read(0), b"\xff" * 2112)
        self.assertEqual(self.db.read(63), b"\xff" * 2112)
        self.db.close(); self.db = self.open()
        self.assertEqual(self.db.read(0), b"\xff" * 2112)

    def test_replay_lost_ack_exactly_once_and_sequence_conflict(self):
        raw = self.req(PROGRAM, 1, TICKET, page=2, length=1, payload=b"\xaa")
        reply = self.db.exchange(raw, ticket=TICKET)
        self.assertEqual(self.db.exchange(raw, ticket=TICKET), reply)
        self.db.close(); self.db = self.open()
        self.assertEqual(self.db.exchange(raw, ticket=TICKET), reply)
        self.assertEqual(self.db.generation, 1)
        self.assertEqual(self.db.db.execute("SELECT programs FROM pages WHERE page=2").fetchone(), (1,))
        other = self.req(PROGRAM, 1, TICKET, page=2, length=1, payload=b"\x00")
        with self.assertRaises(NandError):
            self.db.exchange(other, ticket=TICKET)
        self.assertTrue(self.db.poisoned)

    def test_partial_program_failure_not_success(self):
        for _ in range(4):
            self.assertEqual(self.runop(PROGRAM, page=2, length=1, payload=b"\xaa").result, 0)
        self.assertEqual(self.runop(PROGRAM, page=2, length=1, payload=b"\x00").result, 1)
        self.assertEqual(self.db.generation, 4)
        self.assertEqual(self.db.read(2, 0, 1), b"\xaa")
        self.assertEqual(self.runop(ERASE, page=0).result, 0)
        self.assertEqual(self.runop(PROGRAM, page=2, length=1, payload=b"\x00").result, 0)

    def test_reset_sync_status_preserve_generation_and_data(self):
        self.runop(PROGRAM, page=2, length=1, payload=b"\x41")
        for op in (RESET, SYNC, STATUS):
            r = self.runop(op)
            self.assertEqual((r.result, r.generation), (0, 1))
        self.assertEqual(self.runop(READ, page=2, length=1).payload, b"A")

    def test_bounds_bad_blocks_unknown_identity_quota(self):
        self.assertEqual(self.runop(PROGRAM, page=GEOM.pages, length=1, payload=b"\x00").result, 1)
        self.assertEqual(self.runop(ERASE, page=1).result, 1)
        self.assertEqual(self.db.generation, 0)
        with self.assertRaises(NandError):
            self.req(PROGRAM, 10, TICKET, column=2112, length=1, payload=b"\x00")
        with self.assertRaises(NandError):
            Geometry(data_bytes=512)
        path = self.root / "bad.sqlite"
        with VirtualNand(path, geometry=GEOM, create=True, bad_blocks=[1], max_live_pages=1) as other:
            def op(seq, code, **kw):
                r = request(code, seq, TICKET, image_id=bytes.fromhex(other.image_uuid), **kw)
                return decode_reply(other.exchange(r, ticket=TICKET), r)
            self.assertEqual(op(1, PROGRAM, page=64, length=1, payload=b"\0").result, 1)
            self.assertEqual(op(2, ERASE, page=64).result, 1)
            self.assertEqual(op(3, PROGRAM, page=1, length=1, payload=b"\0").result, 0)
            self.assertEqual(op(4, PROGRAM, page=2, length=1, payload=b"\0").result, 1)
            self.assertEqual(other.read(2), b"\xff" * 2112)
        with self.assertRaises(NandError):
            VirtualNand(path, geometry=GEOM, max_live_pages=2)

    def test_original_cannot_be_destination_even_via_hardlink(self):
        alias = self.root / "alias.sqlite"
        os.link(self.base, alias)
        with self.assertRaises(NandError):
            VirtualNand(alias, geometry=GEOM, base=self.base, base_sha256=self.sha,
                        max_live_pages=GEOM.pages)
        with self.assertRaises(FileExistsError):
            self.db.export(self.base)
        with self.assertRaises(FileExistsError):
            self.db.export(alias)

    def test_bad_hash_short_seed_and_corrupt_wire(self):
        with self.assertRaises(NandError):
            VirtualNand(self.root / "no.sqlite", geometry=GEOM, base=self.base,
                        base_sha256="0" * 64, create=True, max_live_pages=GEOM.pages)
        bad = bytearray(self.req(READ, 1, TICKET, length=10))
        bad[20] ^= 1
        with self.assertRaises(NandError):
            self.db.exchange(bytes(bad), ticket=TICKET)
        self.assertEqual(self.db.generation, 0)
        self.assertFalse((self.root / "no.sqlite").exists())

    def test_export_new_only_matches_logical_raw(self):
        self.runop(PROGRAM, page=3, column=2048, length=1, payload=b"\0")
        dest = self.root / "derived.raw"
        receipt = self.db.export(dest)
        self.assertEqual(receipt["sha256"], hashlib.sha256(dest.read_bytes()).hexdigest())
        self.assertEqual(dest.read_bytes()[3 * 2112 + 2048], 0)
        self.assertNotEqual(receipt["sha256"], self.sha)

    def test_unknown_schema_and_unaccounted_rows_rejected(self):
        self.db.close()
        con = sqlite3.connect(self.dbpath)
        con.execute("CREATE TRIGGER eatpage AFTER INSERT ON pages BEGIN DELETE FROM pages WHERE page=NEW.page; END")
        con.commit(); con.close()
        with self.assertRaises(NandError):
            self.open()
        con = sqlite3.connect(self.dbpath)
        con.execute("DROP TRIGGER eatpage")
        con.execute("INSERT INTO pages VALUES(1,?,1)", (b"\0" * 2112,))
        con.commit(); con.close()
        with self.assertRaises(NandError):
            self.open()
        con = sqlite3.connect(self.dbpath)
        con.execute("DELETE FROM pages"); con.commit(); con.close()
        self.db = self.open()

    def test_wrong_image_and_unknown_seed_program_rejected(self):
        raw = self.req(PROGRAM, 1, TICKET, page=1, length=1, payload=b"\0")
        with VirtualNand(self.root / "different.sqlite", geometry=GEOM,
                         max_live_pages=GEOM.pages, create=True) as other:
            with self.assertRaises(NandError):
                other.exchange(raw, ticket=TICKET)
            self.assertEqual(other.generation, 0)
        self.assertEqual(self.runop(PROGRAM, page=0, length=1, payload=b"\0").result, 1)
        self.assertEqual(self.runop(ERASE, page=0).result, 0)
        self.assertEqual(self.runop(PROGRAM, page=0, length=1, payload=b"\0").result, 0)

    def test_single_controller_lock_and_virtual_bad_marker(self):
        with self.assertRaises(BlockingIOError):
            self.open()
        with VirtualNand(self.root / "bad-marker.sqlite", geometry=GEOM, create=True,
                         bad_blocks=[1], max_live_pages=GEOM.pages) as other:
            self.assertEqual(other.read(64, 2048, 1), b"\0")
            self.assertEqual(other.read(65, 2048, 1), b"\0")
            self.assertEqual(other.read(66, 2048, 1), b"\xff")

    def test_process_death_before_and_after_commit(self):
        # Real OS process exit at the durability boundaries, not a mocked flag.
        self.db.close()
        code = '''
import os,sys
from phoenand import VirtualNand,Geometry
from phoenand.protocol import PROGRAM,request
path,base,sha,phase=sys.argv[1:]
def die(event):
    if event==phase: os._exit(77)
d=VirtualNand(path,geometry=Geometry(blocks=4),base=base,base_sha256=sha,max_live_pages=256,phase=die)
r=request(PROGRAM,1,bytes.fromhex("00112233445566778899aabbccddeeff"),image_id=bytes.fromhex(d.image_uuid),page=10,length=1,payload=b"Z")
d.exchange(r,ticket=bytes.fromhex("00112233445566778899aabbccddeeff"))
'''
        for phase, expected in [("before_commit", b"\xff"), ("after_commit_before_ack", b"Z")]:
            p = subprocess.run([sys.executable, "-c", code, str(self.dbpath), str(self.base), self.sha, phase])
            self.assertEqual(p.returncode, 77)
            self.db = self.open()
            self.assertEqual(self.db.read(10, 0, 1), expected)
            if expected == b"Z":
                r = self.req(PROGRAM, 1, TICKET, page=10, length=1, payload=b"Z")
                self.assertEqual(decode_reply(self.db.exchange(r, ticket=TICKET), r).generation, 1)
            self.db.close()
        self.db = self.open()


if __name__ == "__main__":
    unittest.main()
