"""Durable, isolated NAND semantics backed by a private SQLite COW database.

This module is a HOST backend, not a native hardware isolation boundary. The
base is opened O_RDONLY and is never a SQLite destination. A virtual chip uses
explicit geometry and bad-block policy; it does not claim to model electrical
failure or the undocumented TI controller. Every successful mutation and its
retry receipt commit in one FULL-synchronous transaction.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
import hashlib
import fcntl
import json
import os
from pathlib import Path
import sqlite3
import stat
import struct
from typing import Callable
import uuid
import zlib


class NandError(Exception):
    """A failed operation has not been reported as successful to the guest."""


@dataclass(frozen=True)
class Geometry:
    data_bytes: int = 2048
    oob_bytes: int = 64
    pages_per_block: int = 64
    blocks: int = 1024
    max_programs: int = 4

    def __post_init__(self):
        # A deliberately specified VIRTUAL device; physical chip guesses fail.
        if (self.data_bytes, self.oob_bytes, self.pages_per_block) != (2048, 64, 64):
            raise NandError("unsupported virtual geometry")
        if not 1 <= self.blocks <= 1024 or not 1 <= self.max_programs <= 4:
            raise NandError("unsupported capacity or partial-program policy")

    @property
    def page_bytes(self):
        return self.data_bytes + self.oob_bytes

    @property
    def pages(self):
        return self.blocks * self.pages_per_block

    @property
    def raw_bytes(self):
        return self.pages * self.page_bytes


def _digest_fd(fd: int) -> str:
    h = hashlib.sha256()
    offset = 0
    while True:
        data = os.pread(fd, 1 << 20, offset)
        if not data:
            return h.hexdigest()
        h.update(data)
        offset += len(data)


def _regular(fd: int):
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        raise NandError("only regular files are permitted")


class VirtualNand:
    """One virtual namespace, read-only seed, atomic page/OOB/erase operations.

    This interface has no physical-NAND passthrough and no 'merge into base'
    operation. The database is a separate logical address space even when a
    physical dump is used as a forensic seed. Production should use a fresh
    virtual seed; importing stock user files is a separate explicit operation.
    """

    SCHEMA = "phoenand-cow/1"
    TABLES = {
        "meta": "CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)",
        "pages": "CREATE TABLE pages (page INTEGER PRIMARY KEY, data BLOB NOT NULL, programs INTEGER NOT NULL CHECK(programs>0))",
        "erased": "CREATE TABLE erased (block INTEGER PRIMARY KEY)",
        "sessions": "CREATE TABLE sessions (ticket BLOB PRIMARY KEY, seq INTEGER NOT NULL, digest BLOB NOT NULL, reply BLOB NOT NULL)",
        "mutations": "CREATE TABLE mutations (generation INTEGER PRIMARY KEY, opcode INTEGER NOT NULL, page INTEGER NOT NULL, column_no INTEGER NOT NULL, length INTEGER NOT NULL, before_sha256 TEXT NOT NULL, after_sha256 TEXT NOT NULL)",
    }

    @classmethod
    def _check_schema(cls, connection):
        rows = connection.execute("SELECT type,name,tbl_name,sql FROM sqlite_master ORDER BY name").fetchall()
        seen = set()
        for kind, name, table, sql in rows:
            if kind == "index" and sql is None and (name, table) in {
                    ("sqlite_autoindex_meta_1", "meta"),
                    ("sqlite_autoindex_sessions_1", "sessions")}:
                continue
            if kind != "table" or name not in cls.TABLES or table != name or sql != cls.TABLES[name]:
                raise NandError("unknown or modified COW schema")
            seen.add(name)
        if seen != set(cls.TABLES):
            raise NandError("incomplete COW schema")

    def __init__(self, database, *, geometry=Geometry(), base=None,
                 base_sha256=None, create=False, bad_blocks=(),
                 max_live_pages=65536, phase: Callable[[str], None] | None = None):
        self.geometry = geometry
        self.base_fd = None
        self.database_fd = None
        self.seed_page_hashes = []
        self.db = None
        self.phase = phase or (lambda event: None)
        self.poisoned = False
        self.path = Path(database).absolute()
        if not 0 <= max_live_pages <= geometry.pages:
            raise NandError("invalid virtual page quota")
        bad = sorted(set(bad_blocks))
        if any(type(b) is not int or not 0 <= b < geometry.blocks for b in bad):
            raise NandError("invalid explicit virtual bad-block list")
        if base is not None and bad:
            raise NandError("physical seed and synthetic bad-block overrides cannot be mixed")
        if not self.path.parent.is_dir() or self.path.parent.is_symlink():
            raise NandError("database needs an existing private regular directory")
        for p in (self.path, Path(str(self.path) + "-journal"),
                  Path(str(self.path) + "-wal"), Path(str(self.path) + "-shm")):
            if p.is_symlink():
                raise NandError("symlink output rejected")
            if p.exists() and (not p.is_file() or p.stat().st_nlink != 1):
                raise NandError("nonregular or multiply-linked COW output rejected")
        try:
            if base is not None:
                if not isinstance(base_sha256, str) or len(base_sha256) != 64:
                    raise NandError("seed SHA-256 required")
                self.base_fd = os.open(os.fspath(base), os.O_RDONLY | os.O_NOFOLLOW)
                _regular(self.base_fd)
                fcntl.flock(self.base_fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
                if os.fstat(self.base_fd).st_size != geometry.raw_bytes:
                    raise NandError("seed geometry/length mismatch")
                if _digest_fd(self.base_fd) != base_sha256:
                    raise NandError("seed SHA-256 mismatch")
                # Host-only 2 MiB hash index for a full chip; prevents a changed
                # seed page being acknowledged before the final whole hash.
                whole = hashlib.sha256()
                for page in range(geometry.pages):
                    raw = os.pread(self.base_fd, geometry.page_bytes, page * geometry.page_bytes)
                    if len(raw) != geometry.page_bytes:
                        raise NandError("short seed during hash indexing")
                    self.seed_page_hashes.append(hashlib.sha256(raw).digest())
                    whole.update(raw)
                if whole.hexdigest() != base_sha256:
                    raise NandError("seed changed during hash indexing")
            elif base_sha256 is not None:
                raise NandError("hash supplied without a seed")

            flags = os.O_RDWR | os.O_NOFOLLOW
            if create:
                flags |= os.O_CREAT | os.O_EXCL
            self.database_fd = os.open(self.path, flags, 0o600)
            _regular(self.database_fd)
            fcntl.flock(self.database_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            if self.base_fd is not None:
                a, b = os.fstat(self.database_fd), os.fstat(self.base_fd)
                if (a.st_dev, a.st_ino) == (b.st_dev, b.st_ino):
                    raise NandError("database aliases immutable seed")
            if not create:
                # Read only schema before permitting SQLite journal recovery.
                # Runtime never modifies the schema; data are checked AFTER
                # normal rollback recovery in the writable connection.
                ro = sqlite3.connect(self.path.as_uri() + "?mode=ro&immutable=1", uri=True)
                try:
                    self._check_schema(ro)
                finally:
                    ro.close()
            self.db = sqlite3.connect(self.path, isolation_level=None)
            self.db.execute("PRAGMA journal_mode=DELETE")
            self.db.execute("PRAGMA synchronous=FULL")
            self.db.execute("PRAGMA foreign_keys=ON")
            self.db.execute("PRAGMA trusted_schema=OFF")
            self.db.execute("PRAGMA busy_timeout=1000")
            identity = {"schema": self.SCHEMA, "geometry": asdict(geometry),
                        "base_sha256": base_sha256, "bad_blocks": bad,
                        "max_live_pages": max_live_pages}
            if create:
                self.db.execute("BEGIN IMMEDIATE")
                for statement in self.TABLES.values():
                    self.db.execute(statement)
                self.db.executemany("INSERT INTO meta VALUES(?,?)", [
                    ("identity", json.dumps(identity, sort_keys=True)),
                    ("generation", "0"), ("image_uuid", uuid.uuid4().hex)])
                self.db.execute("COMMIT")
                dfd = os.open(self.path.parent, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    os.fsync(dfd)
                finally:
                    os.close(dfd)
            self._check_schema(self.db)
            row = self.db.execute("SELECT value FROM meta WHERE key='identity'").fetchone()
            if row is None or json.loads(row[0]) != identity:
                raise NandError("COW identity does not match pinned seed/geometry/policy")
            if self.db.execute("PRAGMA quick_check").fetchone()[0] != "ok":
                raise NandError("COW integrity check failed")
            self.base_sha256 = base_sha256
            self.bad_blocks = set(bad)
            self.max_live_pages = max_live_pages
            self.ff = b"\xff" * geometry.page_bytes
            self._check_state()
        except BaseException:
            self.close(verify=False)
            raise

    @property
    def generation(self):
        return int(self.db.execute("SELECT value FROM meta WHERE key='generation'").fetchone()[0])

    @property
    def image_uuid(self):
        return self.db.execute("SELECT value FROM meta WHERE key='image_uuid'").fetchone()[0]

    def descriptor(self):
        return {"schema": self.SCHEMA, "image_uuid": self.image_uuid,
                "geometry": asdict(self.geometry), "base_sha256": self.base_sha256,
                "generation": self.generation, "backend": "host-sqlite-cow",
                "native_transport_implemented": False,
                "physical_isolation_qualified": False}

    def _check_state(self):
        """Reject unknown durable state; no malicious-admin guarantee claimed."""
        from .protocol import PROGRAM, ERASE, _decode
        meta = dict(self.db.execute("SELECT key,value FROM meta"))
        if set(meta) != {"identity", "generation", "image_uuid"}:
            raise NandError("unknown metadata fields")
        try:
            uuid.UUID(hex=meta["image_uuid"])
            generation = int(meta["generation"])
        except (ValueError, TypeError) as e:
            raise NandError("invalid metadata value") from e
        if str(generation) != meta["generation"] or not 0 <= generation <= 0xffffffff:
            raise NandError("invalid generation")
        pages, erased, expected = {}, set(), 1
        for g, op, p, col, length, before, after in self.db.execute("SELECT * FROM mutations ORDER BY generation"):
            if g != expected:
                raise NandError("mutation generation gap")
            expected += 1
            if not all(isinstance(h, str) and len(h) == 64 and
                       all(c in "0123456789abcdef" for c in h) for h in (before, after)):
                raise NandError("invalid mutation digest")
            self._bounds(p, col, length)
            if p // self.geometry.pages_per_block in self.bad_blocks:
                raise NandError("mutation on declared bad block")
            if op == PROGRAM and length:
                prior = pages.get(p)
                if prior and prior[0] != before:
                    raise NandError("mutation hash chain mismatch")
                count = prior[1] + 1 if prior else 1
                if count > self.geometry.max_programs:
                    raise NandError("mutation program budget mismatch")
                pages[p] = (after, count)
            elif op == ERASE and not col and not length and p % self.geometry.pages_per_block == 0:
                if after != hashlib.sha256(self.ff * self.geometry.pages_per_block).hexdigest():
                    raise NandError("erase result hash mismatch")
                for n in range(p, p + self.geometry.pages_per_block):
                    pages.pop(n, None)
                erased.add(p // self.geometry.pages_per_block)
            else:
                raise NandError("unknown mutation record")
        if expected != generation + 1:
            raise NandError("ledger does not match durable generation")
        actual = set()
        for p, data, programs in self.db.execute("SELECT * FROM pages"):
            if p not in pages or not isinstance(data, bytes) or len(data) != self.geometry.page_bytes:
                raise NandError("unaccounted or invalid overlay page")
            if (hashlib.sha256(data).hexdigest(), programs) != pages[p]:
                raise NandError("overlay page does not match mutation ledger")
            actual.add(p)
        if actual != set(pages) or len(actual) > self.max_live_pages:
            raise NandError("missing page or invalid quota")
        if {b for b, in self.db.execute("SELECT block FROM erased")} != erased:
            raise NandError("unaccounted erased block")
        for ticket, seq, digest, reply in self.db.execute("SELECT * FROM sessions"):
            frame = _decode(bytes(reply), b"PNR1")
            if frame.ticket != ticket or frame.sequence != seq or not isinstance(digest, bytes) or len(digest) != 32:
                raise NandError("invalid durable response receipt")
            if frame.generation > generation or frame.image_id.hex() != self.image_uuid:
                raise NandError("response exceeds durable generation")

    def _bounds(self, page, column, length):
        if any(type(n) is not int for n in (page, column, length)):
            raise NandError("integer addresses required")
        if not (0 <= page < self.geometry.pages and 0 <= column <= self.geometry.page_bytes
                and 0 <= length <= self.geometry.page_bytes - column):
            raise NandError("virtual page boundary violation")

    def _page(self, page):
        self._bounds(page, 0, self.geometry.page_bytes)
        row = self.db.execute("SELECT data FROM pages WHERE page=?", (page,)).fetchone()
        if row:
            data = bytes(row[0])
            if len(data) != self.geometry.page_bytes:
                raise NandError("invalid overlay page length")
            return data
        block = page // self.geometry.pages_per_block
        if self.db.execute("SELECT 1 FROM erased WHERE block=?", (block,)).fetchone():
            return self.ff
        if self.base_fd is not None:
            data = os.pread(self.base_fd, self.geometry.page_bytes,
                            page * self.geometry.page_bytes)
            if len(data) != self.geometry.page_bytes:
                raise NandError("short immutable seed read")
            if hashlib.sha256(data).digest() != self.seed_page_hashes[page]:
                raise NandError("immutable seed page changed externally")
            return data
        if block in self.bad_blocks and page % self.geometry.pages_per_block in (0, 1):
            return self.ff[:self.geometry.data_bytes] + b"\x00" + self.ff[self.geometry.data_bytes + 1:]
        return self.ff

    def read(self, page, column=0, length=None):
        if self.poisoned:
            raise NandError("backend is fail-closed after an I/O failure")
        if length is None:
            length = self.geometry.page_bytes - column
        self._bounds(page, column, length)
        return self._page(page)[column:column + length]

    def _program(self, page, column, payload):
        self._bounds(page, column, len(payload))
        if not payload or page // self.geometry.pages_per_block in self.bad_blocks:
            raise NandError("empty program or explicitly bad virtual block")
        old = self._page(page)
        row = self.db.execute("SELECT programs FROM pages WHERE page=?", (page,)).fetchone()
        if row is None and self.base_fd is not None and old != self.ff and not self.db.execute(
                "SELECT 1 FROM erased WHERE block=?", (page // self.geometry.pages_per_block,)).fetchone():
            raise NandError("non-erased seed has unknown program count; virtual erase required")
        count = row[0] if row else 0
        if count >= self.geometry.max_programs:
            raise NandError("virtual partial-program limit reached; erase required")
        if row is None:
            used = self.db.execute("SELECT count(*) FROM pages").fetchone()[0]
            if used >= self.max_live_pages:
                raise NandError("virtual storage quota exhausted")
        new = bytearray(old)
        # NAND programs clear bits; a '1' does NOT restore a previously zero bit.
        for i, b in enumerate(payload):
            new[column + i] &= b
        new = bytes(new)
        self.db.execute("INSERT OR REPLACE INTO pages VALUES(?,?,?)", (page, new, count + 1))
        if self.db.execute("SELECT data,programs FROM pages WHERE page=?", (page,)).fetchone() != (new, count + 1):
            raise NandError("program read-after-write verification failed")
        return hashlib.sha256(old).hexdigest(), hashlib.sha256(new).hexdigest()

    def _erase(self, page):
        self._bounds(page, 0, 0)
        ppb = self.geometry.pages_per_block
        if page % ppb or page // ppb in self.bad_blocks:
            raise NandError("unaligned erase or explicitly bad virtual block")
        h = hashlib.sha256()
        for p in range(page, page + ppb):
            h.update(self._page(p))
        self.db.execute("DELETE FROM pages WHERE page>=? AND page<?", (page, page + ppb))
        self.db.execute("INSERT OR IGNORE INTO erased VALUES(?)", (page // ppb,))
        if self.db.execute("SELECT 1 FROM pages WHERE page>=? AND page<? LIMIT 1", (page, page + ppb)).fetchone():
            raise NandError("erase left programmed overlay pages")
        if not self.db.execute("SELECT 1 FROM erased WHERE block=?", (page // ppb,)).fetchone():
            raise NandError("erase tombstone was not stored")
        after = hashlib.sha256()
        for _ in range(ppb):
            after.update(self.ff)
        return h.hexdigest(), after.hexdigest()

    def exchange(self, request, *, ticket):
        """Process one validated PNV frame with persistent exact-request retry.

        A retry of the latest sequence returns the committed response. A stale
        sequence or same sequence with different bytes is rejected. Session
        tickets bind a controller to THIS opened image; there is no implicit
        reconnection to some other image after a disconnect.
        """
        from .protocol import decode_request, encode_reply, READ, PROGRAM, ERASE, SYNC, RESET, STATUS
        if self.poisoned:
            raise NandError("backend poisoned; reopen and verify before use")
        frame = decode_request(request)
        if frame.ticket != ticket or len(ticket) != 16:
            raise NandError("session ticket mismatch")
        if frame.image_id.hex() != self.image_uuid:
            raise NandError("virtual image identity mismatch")
        request_digest = hashlib.sha256(request).digest()
        try:
            self.db.execute("BEGIN IMMEDIATE")
            self._check_schema(self.db)
            old = self.db.execute("SELECT seq,digest,reply FROM sessions WHERE ticket=?", (ticket,)).fetchone()
            if old and frame.sequence == old[0]:
                if old[1] != request_digest:
                    raise NandError("sequence reuse with different operation")
                reply = bytes(old[2])
                self.db.execute("ROLLBACK")
                return reply
            if frame.sequence != (old[0] + 1 if old else 1):
                raise NandError("nonsequential request")
            generation = self.generation
            payload, result, changed = b"", 0, None
            # Semantic failure is committed as a failure receipt, never success.
            self.db.execute("SAVEPOINT operation")
            try:
                if frame.opcode == READ:
                    payload = self.read(frame.page, frame.column, frame.length)
                elif frame.opcode == PROGRAM:
                    changed = self._program(frame.page, frame.column, frame.payload)
                elif frame.opcode == ERASE:
                    changed = self._erase(frame.page)
                elif frame.opcode not in (SYNC, RESET, STATUS):
                    raise NandError("unknown operation")
                if changed:
                    if generation >= 0xffffffff:
                        raise NandError("generation exhausted")
                    generation += 1
                    self.db.execute("UPDATE meta SET value=? WHERE key='generation'", (str(generation),))
                    self.db.execute("INSERT INTO mutations VALUES(?,?,?,?,?,?,?)", (
                        generation, frame.opcode, frame.page, frame.column, frame.length, *changed))
            except NandError:
                self.db.execute("ROLLBACK TO operation")
                generation = self.generation
                result, payload = 1, b""
            self.db.execute("RELEASE operation")
            reply = encode_reply(frame, result=result, generation=generation, payload=payload)
            self.db.execute("INSERT OR REPLACE INTO sessions VALUES(?,?,?,?)", (
                ticket, frame.sequence, request_digest, reply))
            self.phase("before_commit")
            self.db.execute("COMMIT")
            # FULL synchronous COMMIT returned. Only now can a successful ACK be
            # sent; a lost ACK is recovered by the identical request receipt.
            self.phase("after_commit_before_ack")
            return reply
        except BaseException:
            self.poisoned = True
            if self.db.in_transaction:
                self.db.execute("ROLLBACK")
            # A protocol rejection is a closed controller session. Caller must
            # inspect/reopen; no fallback to physical NAND is available.
            raise

    def export(self, destination):
        """Create a new derived image, never overwrite any existing file."""
        if self.poisoned:
            raise NandError("poisoned backend cannot export")
        destination = Path(destination)
        if destination.exists() or destination.is_symlink():
            raise FileExistsError(destination)
        temporary = destination.with_name(destination.name + ".partial-" + uuid.uuid4().hex)
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        h = hashlib.sha256()
        try:
            self.db.execute("BEGIN")
            for page in range(self.geometry.pages):
                data = self._page(page)
                h.update(data)
                view = memoryview(data)
                while view:
                    n = os.write(fd, view)
                    if n <= 0:
                        raise NandError("short export write")
                    view = view[n:]
            os.fsync(fd)
            self.db.execute("COMMIT")
            os.link(temporary, destination)
            dfd = os.open(destination.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(dfd)
            finally:
                os.close(dfd)
        except BaseException:
            if self.db.in_transaction:
                self.db.execute("ROLLBACK")
            raise
        finally:
            os.close(fd)
            temporary.unlink(missing_ok=True)
        return {"sha256": h.hexdigest(), "bytes": self.geometry.raw_bytes,
                "classification": "derived-virtual-image", "image_uuid": self.image_uuid}

    def close(self, *, verify=True):
        failed = False
        if self.base_fd is not None:
            if verify and getattr(self, "base_sha256", None):
                failed = _digest_fd(self.base_fd) != self.base_sha256
            os.close(self.base_fd)
            self.base_fd = None
        if self.db is not None:
            self.db.close()
            self.db = None
        if self.database_fd is not None:
            os.close(self.database_fd)
            self.database_fd = None
        if failed:
            raise NandError("immutable seed changed externally during run")

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
