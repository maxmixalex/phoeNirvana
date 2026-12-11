"""Bounded, sparse logical block container, derived from SI-1 and SI-2 COWs.

SQLite is the portable container, not VHD/VHDX. No NAND/OOB/erase interface,
physical extents, devices, or write-through to the optional immutable lower.
One write/discard is one FULL-synchronous SQLite rollback-journal transaction.
The caller serializes access; an exclusive advisory lock excludes cooperating
writers. The containing directory must be private to the trusted host.
"""
from __future__ import annotations

from collections import Counter, deque
import fcntl
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import stat
import struct
import uuid


class DiskError(Exception):
    """No success was acknowledged; after I/O failure reopen before retrying."""


def _regular(fd):
    s = os.fstat(fd)
    if not stat.S_ISREG(s.st_mode):
        raise DiskError("only regular host files are supported")
    return s


def _digest_fd(fd):
    h, off = hashlib.sha256(), 0
    while True:
        data = os.pread(fd, 65536, off)
        if not data:
            return h.hexdigest()
        h.update(data)
        off += len(data)


class VirtualDisk:
    """Private logical volume, optional pinned lower, and durable COW writes.

    A successful write is durable under the host's SQLite/fsync contract. A
    lost acknowledgement can leave the whole transaction committed; it must
    never be interpreted as rollback. Reopen and inspect before application
    recovery. No retry receipts or exactly-once transport are claimed.
    """

    VERSION = 1
    APPLICATION_ID = 0x50445631
    KIND = "phoedisk-logical-cow/1"
    MAX_TRANSFER_BYTES = 8192
    DEFAULT_CAPACITY_BYTES = 64 * 1024 * 1024
    CACHE_KIB = 256
    TRACE_LIMIT = 64
    TABLES = {
        "meta": "CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)",
        "sectors": "CREATE TABLE sectors (lba INTEGER PRIMARY KEY, data BLOB NOT NULL, digest BLOB NOT NULL)",
        "lower_hashes": "CREATE TABLE lower_hashes (lba INTEGER PRIMARY KEY, digest BLOB NOT NULL)",
    }

    def __init__(self, path, *, create=False, capacity_bytes=None,
                 sector_bytes=2048, sectors=None, readonly=False, base=None,
                 base_sha256=None, expected_uuid=None, phase=None):
        if sectors is not None:
            if type(sectors) is not int or sectors < 1:
                raise DiskError("invalid logical sector count")
            if capacity_bytes is not None and capacity_bytes != sectors * sector_bytes:
                raise DiskError("inconsistent capacity")
            capacity_bytes = sectors * sector_bytes
        if (type(sector_bytes) is not int or sector_bytes not in (512, 1024, 2048, 4096)
                or (capacity_bytes is not None and
                    (type(capacity_bytes) is not int or capacity_bytes < sector_bytes
                     or capacity_bytes % sector_bytes or capacity_bytes > 0xffffffff))):
            raise DiskError("unsupported or unaligned logical geometry")
        if create and readonly:
            raise DiskError("cannot create a readonly namespace")
        if create and capacity_bytes is None:
            capacity_bytes = self.DEFAULT_CAPACITY_BYTES
        if base is None and base_sha256 is not None:
            raise DiskError("lower digest supplied without lower file")
        if base is not None and (not isinstance(base_sha256, str) or
                len(base_sha256) != 64 or any(c not in "0123456789abcdef" for c in base_sha256)):
            raise DiskError("lower SHA-256 must be explicitly pinned")

        self.path = Path(path).absolute()
        self.db = self.fd = self.base_fd = None
        self.readonly, self.poisoned = bool(readonly), False
        self.phase = phase or (lambda event: None)
        self.trace, self.counts = deque(maxlen=self.TRACE_LIMIT), Counter()
        self.generation = 0
        self.base_sha256 = base_sha256
        self._base_stat = None
        try:
            if not self.path.parent.is_dir() or self.path.parent.is_symlink():
                raise DiskError("container requires a private regular directory")
            self._check_paths()
            if base is not None:
                self.base_fd = os.open(base, os.O_RDONLY | os.O_NOFOLLOW)
                self._base_stat = _regular(self.base_fd)
                fcntl.flock(self.base_fd, fcntl.LOCK_SH | fcntl.LOCK_NB)

            flags = (os.O_RDONLY if readonly else os.O_RDWR) | os.O_NOFOLLOW
            if create:
                flags |= os.O_CREAT | os.O_EXCL
            self.fd = os.open(self.path, flags, 0o600)
            s = _regular(self.fd)
            if s.st_nlink != 1:
                raise DiskError("multiply-linked container rejected")
            self._file_id = (s.st_dev, s.st_ino)
            fcntl.flock(self.fd, (fcntl.LOCK_SH if readonly else fcntl.LOCK_EX) | fcntl.LOCK_NB)
            if self._base_stat and self._file_id == (self._base_stat.st_dev, self._base_stat.st_ino):
                raise DiskError("container aliases immutable lower")

            if not create:
                # Validate the immutable schema/identity before any writable
                # SQLite open may recover its own interrupted transaction.
                ro = sqlite3.connect(self.path.as_uri() + "?mode=ro&immutable=1", uri=True)
                ro.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 65536)
                try:
                    self._check_schema(ro)
                    ident = self._identity(ro)
                    if expected_uuid is not None and ro.execute(
                            "SELECT value FROM meta WHERE key='uuid'").fetchone() != (expected_uuid,):
                        raise DiskError("unexpected container UUID")
                    if (ident["sector_bytes"] != sector_bytes or
                        (capacity_bytes is not None and ident["capacity_bytes"] != capacity_bytes) or
                        ident["base_sha256"] != base_sha256):
                        raise DiskError("container geometry/lower identity mismatch")
                    capacity_bytes = ident["capacity_bytes"]
                finally:
                    ro.close()

            self.sector_bytes = self.SECTOR = sector_bytes
            self.capacity_bytes = capacity_bytes
            self.sectors = capacity_bytes // sector_bytes
            self._zero = bytes(sector_bytes)
            if self.base_fd is not None and self._base_stat.st_size != capacity_bytes:
                raise DiskError("lower length differs from logical capacity")
            self.db = sqlite3.connect(self.path.as_uri() + ("?mode=ro" if readonly else "?mode=rw"),
                                      uri=True, isolation_level=None)
            self.db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 65536)
            self.db.execute("PRAGMA trusted_schema=OFF")
            self.db.execute("PRAGMA cache_size=-256")
            self.db.execute("PRAGMA mmap_size=0")
            self.db.execute("PRAGMA temp_store=FILE")
            self.db.execute("PRAGMA busy_timeout=1000")
            if not readonly:
                if self.db.execute("PRAGMA journal_mode=DELETE").fetchone()[0] != "delete":
                    raise DiskError("rollback journal unavailable")
                self.db.execute("PRAGMA synchronous=FULL")
            if create:
                self.db.execute("PRAGMA page_size=4096")
                self.db.execute("BEGIN IMMEDIATE")
                self.db.execute(f"PRAGMA application_id={self.APPLICATION_ID}")
                self.db.execute(f"PRAGMA user_version={self.VERSION}")
                for statement in self.TABLES.values():
                    self.db.execute(statement)
                ident = {"kind": self.KIND, "capacity_bytes": capacity_bytes,
                         "sector_bytes": sector_bytes, "base_sha256": base_sha256}
                self.db.executemany("INSERT INTO meta VALUES(?,?)", [
                    ("identity", json.dumps(ident, sort_keys=True)),
                    ("generation", "0"), ("uuid", uuid.uuid4().hex)])
                if self.base_fd is not None:
                    whole = hashlib.sha256()
                    for lba in range(self.sectors):
                        data = os.pread(self.base_fd, sector_bytes, lba * sector_bytes)
                        if len(data) != sector_bytes:
                            raise DiskError("short immutable lower")
                        whole.update(data)
                        self.db.execute("INSERT INTO lower_hashes VALUES(?,?)",
                                        (lba, hashlib.sha256(data).digest()))
                    if whole.hexdigest() != base_sha256:
                        raise DiskError("lower SHA-256 mismatch")
                self.db.execute("COMMIT")
                self._sync_directory()
            self._check_file()
            self._check_schema(self.db)
            self._check_state()
            if expected_uuid is not None and self.image_uuid != expected_uuid:
                raise DiskError("unexpected container UUID")
        except BaseException:
            self.close(verify=False)
            raise

    def _check_paths(self):
        for suffix in ("", "-journal", "-wal", "-shm"):
            p = Path(str(self.path) + suffix)
            if p.is_symlink():
                raise DiskError("symlink container/sidecar rejected")
            if p.exists() and (not p.is_file() or p.stat().st_nlink != 1):
                raise DiskError("nonregular or multiply-linked container/sidecar rejected")

    @classmethod
    def _check_schema(cls, db):
        if (db.execute("PRAGMA application_id").fetchone()[0] != cls.APPLICATION_ID or
                db.execute("PRAGMA user_version").fetchone()[0] != cls.VERSION):
            raise DiskError("unknown container format/version")
        seen = set()
        for kind, name, table, sql in db.execute("SELECT type,name,tbl_name,sql FROM sqlite_master"):
            if (kind, name, table, sql) == ("index", "sqlite_autoindex_meta_1", "meta", None):
                continue
            if kind != "table" or name not in cls.TABLES or name != table or sql != cls.TABLES[name]:
                raise DiskError("unknown or modified container schema")
            seen.add(name)
        if seen != set(cls.TABLES):
            raise DiskError("incomplete container schema")

    @classmethod
    def _identity(cls, db):
        try:
            ident = json.loads(db.execute("SELECT value FROM meta WHERE key='identity'").fetchone()[0])
            cap, size = ident["capacity_bytes"], ident["sector_bytes"]
            if (set(ident) != {"kind", "capacity_bytes", "sector_bytes", "base_sha256"}
                    or ident["kind"] != cls.KIND or type(cap) is not int
                    or type(size) is not int or size not in (512, 1024, 2048, 4096)
                    or cap < size or cap > 0xffffffff or cap % size):
                raise ValueError("invalid geometry")
            return ident
        except (TypeError, ValueError, KeyError, IndexError) as ex:
            raise DiskError("invalid container identity") from ex

    def _check_state(self):
        if self.db.execute("PRAGMA quick_check").fetchone()[0] != "ok":
            raise DiskError("container integrity check failed")
        self._identity(self.db)
        meta = dict(self.db.execute("SELECT key,value FROM meta"))
        if set(meta) != {"identity", "generation", "uuid"}:
            raise DiskError("unknown container metadata")
        try:
            generation = int(meta["generation"])
            parsed = uuid.UUID(hex=meta["uuid"])
            if (parsed.hex != meta["uuid"] or not parsed.int or
                    str(generation) != meta["generation"] or not 0 <= generation <= 0xffffffff):
                raise ValueError("noncanonical metadata")
        except (ValueError, TypeError) as ex:
            raise DiskError("invalid UUID/generation") from ex
        self.generation, self.image_uuid = generation, parsed.hex
        for lba, data, digest in self.db.execute("SELECT lba,data,digest FROM sectors ORDER BY lba"):
            if (type(lba) is not int or not 0 <= lba < self.sectors or
                    not isinstance(data, bytes) or len(data) != self.sector_bytes or
                    not isinstance(digest, bytes) or hashlib.sha256(data).digest() != digest):
                raise DiskError("invalid or corrupted logical sector")
        whole, expected = hashlib.sha256(), 0
        for lba, digest in self.db.execute("SELECT lba,digest FROM lower_hashes ORDER BY lba"):
            if self.base_fd is None or lba != expected or len(digest) != 32:
                raise DiskError("invalid immutable lower index")
            data = os.pread(self.base_fd, self.sector_bytes, lba * self.sector_bytes)
            if len(data) != self.sector_bytes or hashlib.sha256(data).digest() != digest:
                raise DiskError("immutable lower changed")
            whole.update(data)
            expected += 1
        if self.base_fd is not None and (expected != self.sectors or whole.hexdigest() != self.base_sha256):
            raise DiskError("immutable lower/index identity mismatch")

    def _check_file(self):
        if self.db is None or self.fd is None or self.poisoned:
            raise DiskError("closed or faulted container; reopen required")
        self._check_paths()
        s = os.stat(self.path, follow_symlinks=False)
        if (s.st_dev, s.st_ino) != self._file_id or s.st_nlink != 1:
            self.poisoned = True
            raise DiskError("container replaced or aliased while open")
        if self.base_fd is not None:
            current = os.fstat(self.base_fd)
            if (current.st_size, current.st_mtime_ns, current.st_ctime_ns) != (
                    self._base_stat.st_size, self._base_stat.st_mtime_ns, self._base_stat.st_ctime_ns):
                self.poisoned = True
                raise DiskError("immutable lower changed while open")

    def _bounds(self, lba, count, *, bounded=True):
        self._check_file()
        if (type(lba) is not int or type(count) is not int or lba < 0 or count < 1
                or lba >= self.sectors or count > self.sectors - lba
                or (bounded and count > self.MAX_TRANSFER_BYTES // self.sector_bytes)):
            raise DiskError("logical range outside volume or transfer window")

    def _record(self, op, **fields):
        self.counts[op] += 1
        self.trace.append({"op": op, "generation": self.generation, **fields})

    def read(self, lba, count=1):
        self._bounds(lba, count)
        out = bytearray(count * self.sector_bytes)
        try:
            for i in range(count):
                row = self.db.execute("SELECT data,digest FROM sectors WHERE lba=?", (lba+i,)).fetchone()
                if row:
                    data, digest = row
                elif self.base_fd is not None:
                    data = os.pread(self.base_fd, self.sector_bytes, (lba+i)*self.sector_bytes)
                    digest = self.db.execute("SELECT digest FROM lower_hashes WHERE lba=?", (lba+i,)).fetchone()[0]
                else:
                    data, digest = self._zero, hashlib.sha256(self._zero).digest()
                if len(data) != self.sector_bytes or hashlib.sha256(data).digest() != digest:
                    raise DiskError("logical sector checksum mismatch")
                out[i*self.sector_bytes:(i+1)*self.sector_bytes] = data
            self._check_file()
        except BaseException:
            self.poisoned = True
            raise
        result = bytes(out)
        self._record("read", lba=lba, count=count, sha256=hashlib.sha256(result).hexdigest())
        return result

    def _transaction(self, operation):
        if self.readonly:
            raise DiskError("readonly volume")
        if self.generation == 0xffffffff:
            raise DiskError("generation exhausted")
        try:
            self.phase("before_begin")
            self.db.execute("BEGIN IMMEDIATE")
            operation()
            self.db.execute("UPDATE meta SET value=? WHERE key='generation'", (str(self.generation+1),))
            self.phase("before_commit")
            self.db.execute("COMMIT")
            # Anything after this point can fail with committed data. Never
            # return success on that path or silently replay the request.
            self.phase("after_commit")
            self.generation += 1
        except BaseException:
            self.poisoned = True
            if self.db.in_transaction:
                self.db.execute("ROLLBACK")
            raise
        return self.generation

    def write(self, lba, data):
        if not isinstance(data, (bytes, bytearray, memoryview)):
            raise DiskError("write requires a byte buffer")
        length = data.nbytes if isinstance(data, memoryview) else len(data)
        if not length or length % self.sector_bytes:
            raise DiskError("write requires whole sectors")
        self._bounds(lba, length//self.sector_bytes)
        data = bytes(data)
        count = len(data)//self.sector_bytes
        def operation():
            for i in range(count):
                block = data[i*self.sector_bytes:(i+1)*self.sector_bytes]
                if block == self._zero and self.base_fd is None:
                    self.db.execute("DELETE FROM sectors WHERE lba=?", (lba+i,))
                else:
                    self.db.execute("INSERT INTO sectors VALUES(?,?,?) ON CONFLICT(lba) DO UPDATE SET data=excluded.data,digest=excluded.digest",
                                    (lba+i, block, hashlib.sha256(block).digest()))
        generation = self._transaction(operation)
        self._record("write", lba=lba, count=count, sha256=hashlib.sha256(data).hexdigest())
        return generation

    def discard(self, lba, count):
        """Zero range atomically. Lower-backed volumes need explicit zero rows."""
        self._bounds(lba, count, bounded=False)
        def operation():
            if self.base_fd is None:
                self.db.execute("DELETE FROM sectors WHERE lba>=? AND lba<?", (lba, lba+count))
            else:
                digest = hashlib.sha256(self._zero).digest()
                for sector in range(lba, lba+count):
                    self.db.execute("INSERT INTO sectors VALUES(?,?,?) ON CONFLICT(lba) DO UPDATE SET data=excluded.data,digest=excluded.digest",
                                    (sector, self._zero, digest))
        generation = self._transaction(operation)
        self._record("discard", lba=lba, count=count)
        return generation

    def _sync_directory(self):
        fd = os.open(self.path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    def sync(self):
        self._check_file()
        if self.readonly:
            self._record("sync")
            return self.generation
        try:
            self.phase("before_flush")
            os.fsync(self.fd)
            self._sync_directory()
            self.phase("after_flush")
        except BaseException:
            self.poisoned = True
            raise
        self._record("sync")
        return self.generation

    flush = sync
    read_sectors = read
    write_sectors = write

    def pread(self, count, offset):
        if type(count) is not int or type(offset) is not int or offset % self.sector_bytes or count % self.sector_bytes:
            raise DiskError("unaligned byte read")
        return self.read(offset//self.sector_bytes, count//self.sector_bytes)

    def pwrite(self, data, offset):
        if type(offset) is not int or offset % self.sector_bytes:
            raise DiskError("unaligned byte write")
        return self.write(offset//self.sector_bytes, data)

    def state(self):
        self._check_file()
        h, n = hashlib.sha256(), 0
        for lba, data in self.db.execute("SELECT lba,data FROM sectors ORDER BY lba"):
            h.update(struct.pack("<I", lba) + data)
            n += 1
        return {"uuid": self.image_uuid, "generation": self.generation,
                "stored_sectors": n, "semantic_sha256": h.hexdigest(),
                "sector_bytes": self.sector_bytes, "sectors": self.sectors,
                "capacity_bytes": self.capacity_bytes, "base_sha256": self.base_sha256}

    def descriptor(self):
        return {**self.state(), "kind": self.KIND, "readonly": self.readonly,
                "max_transfer_bytes": self.MAX_TRANSFER_BYTES, "cache_kib": self.CACHE_KIB,
                "trace_limit": self.TRACE_LIMIT, "backend": "host-sqlite-rollback-cow",
                "native_transport_implemented": False, "physical_isolation_qualified": False}

    def close(self, *, verify=True):
        failure = None
        if verify and self.base_fd is not None:
            try:
                if _digest_fd(self.base_fd) != self.base_sha256:
                    failure = DiskError("immutable lower changed before close")
            except BaseException as ex:
                failure = ex
        if self.db is not None:
            self.db.close()
            self.db = None
        for name in ("fd", "base_fd"):
            fd = getattr(self, name, None)
            if fd is not None:
                os.close(fd)
                setattr(self, name, None)
        if failure is not None:
            raise failure

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()


# Compatibility name for the separately frozen SI-2 resource harness. Its old
# container version is intentionally not accepted or mutated implicitly.
LogicalBlock = VirtualDisk
