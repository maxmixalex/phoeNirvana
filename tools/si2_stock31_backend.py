#!/usr/bin/env python3
"""Strict, isolated lower disk for the offline original-3.1 REL composition.

This is a host callback helper, not a retained old-OS service or physical disk
driver. The source is pinned and kept open read-only. Only a new, independent
child can be written, after an explicit mutation gate. A failed call is never
replayed. A post-commit failure can leave data committed without an ack.
"""
from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import stat
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "host"))
from phoedisk import DiskError, VirtualDisk


SOURCE = {
    "path": "/tmp/phoe-si2-resource-rebuild-5c096d0e35c7/strict-r1/resources.sqlite",
    "bytes": 32763904,
    "sha256": "03b8b8603e42df0a0ac651c67ec3222b67e635ed6e87d7f61ff206dd46fbc334",
    "uuid": "20b5672a59b14e7aa04937e607615fef",
    "generation": 2023,
    "sectors": 15555,
    "sector_bytes": 2048,
    "stored_sectors": 7974,
    "semantic_sha256": "090710f3c49337d63579098bab6c88fd4eba6a37e951a72fb00e834929519a80",
}


class BackendError(DiskError):
    pass


def _sha_fd(fd):
    digest, offset = hashlib.sha256(), 0
    while True:
        chunk = os.pread(fd, 65536, offset)
        if not chunk:
            return digest.hexdigest()
        digest.update(chunk)
        offset += len(chunk)


def _regular(fd):
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise BackendError("only singly linked regular files are allowed")
    return info


def _parent(path):
    path = Path(path).absolute()
    if path.parent.resolve() != path.parent or not path.parent.is_dir():
        raise BackendError("an existing regular parent without symlinks is required")
    return path


def _sha_path(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        _regular(fd)
        return _sha_fd(fd)
    finally:
        os.close(fd)


def _write_all(fd, data):
    view = memoryview(data)
    while view:
        count = os.write(fd, view)
        if count <= 0:
            raise BackendError("short host write")
        view = view[count:]


def _sync_parent(path):
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


class Stock31Backend:
    """Serialized bounded callbacks with a persistent JSONL audit, no payloads.

    ``write`` returns a generation, NOT a sector count. The ARM hook must
    return its requested count only after this helper returns successfully.
    ``finish`` inspects the final disk read-only, including after a failed ack;
    that inspection is not an operation retry or implicit recovery write.
    """

    max_transfer_bytes = 8192
    FAILURE_PHASES = frozenset(("before_begin", "before_commit", "after_commit",
                                "before_flush", "after_flush"))

    def __init__(self, child, *, trace_path=None):
        self._start(child, trace_path=trace_path, readonly=False, expected_sha=None)

    @classmethod
    def open_verified(cls, child, *, expected_sha256, readonly=True, trace_path=None):
        if readonly is not True:
            raise BackendError("existing children may only be reopened read-only")
        if (not isinstance(expected_sha256, str) or len(expected_sha256) != 64
                or any(c not in "0123456789abcdef" for c in expected_sha256)):
            raise BackendError("a canonical pinned child SHA-256 is required")
        result = cls.__new__(cls)
        result._start(child, trace_path=trace_path, readonly=True, expected_sha=expected_sha256)
        return result

    def _start(self, child, *, trace_path, readonly, expected_sha):
        self.path = _parent(child)
        self.readonly = readonly
        self.sectors, self.sector_bytes = SOURCE["sectors"], SOURCE["sector_bytes"]
        self.source = dict(SOURCE)
        self.mutation_gate = False
        self.fault = None
        self.closed = False
        self.counts, self.attempts = Counter(), Counter()
        self.events, self._last_generation = 0, None
        self._source = self._disk = self._trace_fd = None
        self._armed_failure = None
        self._receipt = None
        suffix = ".readonly.trace.jsonl" if readonly else ".trace.jsonl"
        self.trace_path = _parent(trace_path or str(self.path) + suffix)
        if self.trace_path in (self.path, Path(self.source["path"])):
            raise BackendError("audit must have its own new path")
        try:
            self._trace_fd = os.open(self.trace_path, os.O_WRONLY | os.O_CREAT |
                                     os.O_EXCL | os.O_NOFOLLOW, 0o600)
            _regular(self._trace_fd)
            self._source = VirtualDisk(self.source["path"], readonly=True,
                sectors=self.sectors, sector_bytes=self.sector_bytes,
                expected_uuid=self.source["uuid"])
            self.source_initial = self._validate_source()
            if readonly:
                if _sha_path(self.path) != expected_sha:
                    raise BackendError("child SHA-256 does not match pinned final state")
            else:
                self._copy_source()
                expected_sha = self.source["sha256"]
            self._disk = VirtualDisk(self.path, readonly=readonly, sectors=self.sectors,
                sector_bytes=self.sector_bytes, expected_uuid=self.source["uuid"],
                phase=self._phase)
            if self._disk._file_id == self._source._file_id:
                raise BackendError("child aliases pinned resource source")
            if _sha_fd(self._disk.fd) != expected_sha:
                raise BackendError("child changed while opening")
            self.initial_state = self._disk.state()
            self.initial_sha256 = expected_sha
            self._last_generation = self._disk.generation
            self._record("open", readonly=readonly, mutation_gate=False,
                         child_sha256=expected_sha, state=self.initial_state,
                         source=self.source)
        except BaseException:
            self._release()
            raise

    def _validate_source(self):
        state = self._source.state()
        info = _regular(self._source.fd)
        if (info.st_size != self.source["bytes"]
                or _sha_fd(self._source.fd) != self.source["sha256"]
                or any(state[key] != self.source[key] for key in
                       ("uuid", "generation", "sectors", "sector_bytes",
                        "stored_sectors", "semantic_sha256"))
                or state["base_sha256"] is not None):
            raise BackendError("pinned resource source identity/content mismatch")
        return state

    def _copy_source(self):
        fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        try:
            _regular(fd)
            digest, offset = hashlib.sha256(), 0
            while True:
                chunk = os.pread(self._source.fd, 65536, offset)
                if not chunk:
                    break
                digest.update(chunk)
                _write_all(fd, chunk)
                offset += len(chunk)
            if offset != self.source["bytes"] or digest.hexdigest() != self.source["sha256"]:
                raise BackendError("source changed during copy")
            os.fsync(fd)
        finally:
            os.close(fd)
        _sync_parent(self.path)

    @property
    def generation(self):
        return self._disk.generation if self._disk is not None else self._last_generation

    def _record(self, event, **fields):
        self.events += 1
        row = {"seq": self.events, "event": event, "generation": self.generation, **fields}
        try:
            _write_all(self._trace_fd, (json.dumps(row, sort_keys=True) + "\n").encode())
        except BaseException as error:
            self.fault = self.fault or {"kind": "audit_io", "error": str(error),
                                       "outcome": "operation may have completed; no retry"}
            raise

    def _live(self):
        if self.closed or self._disk is None:
            raise BackendError("closed backend")
        if self.fault is not None:
            raise BackendError("faulted backend; no retry is permitted")

    def enable_mutations(self, reason):
        self._live()
        if self.readonly:
            raise BackendError("readonly reopen cannot enable mutations")
        if not isinstance(reason, str) or not reason.strip() or len(reason) > 200:
            raise BackendError("a short explicit workload reason is required")
        self._record("mutation_gate", enabled=True, reason=reason)
        self.mutation_gate = True

    def arm_failure(self, phase):
        """One injected host error, recorded before use; never a guest success."""
        self._live()
        if self.readonly or phase not in self.FAILURE_PHASES or self._armed_failure is not None:
            raise BackendError("invalid or already armed failure")
        self._record("arm_failure", phase=phase)
        self._armed_failure = phase

    def _phase(self, phase):
        if phase == self._armed_failure:
            self._armed_failure = None
            self._record("injected_failure", phase=phase)
            raise BackendError("injected failure: " + phase)

    def _range(self, lba, count):
        if (type(lba) is not int or type(count) is not int or count < 1 or lba < 0
                or lba >= self.sectors or count > self.sectors - lba
                or count > self.max_transfer_bytes // self.sector_bytes):
            raise BackendError("range outside volume or 8192-byte transfer window")

    def _call(self, op, operation, **fields):
        self._live()
        self.attempts[op] += 1
        before = self.generation
        self._record("request", op=op, **fields)
        try:
            result = operation()
            self._record("success", op=op, before_generation=before, **fields,
                         **({"sha256": hashlib.sha256(result).hexdigest()} if op == "read" else {}))
            self._last_generation = self.generation
            self.counts[op] += 1
            return result
        except BaseException as error:
            self.fault = self.fault or {"kind": op, "error": str(error),
                "before_generation": before, "last_acknowledged_generation": self._last_generation,
                "outcome": "unknown until read-only inspection; no retry"}
            try:
                self._record("failure", op=op, error=str(error), **fields)
            except BaseException:
                pass
            raise

    def read(self, lba, count=1):
        def operation():
            self._range(lba, count)
            return self._disk.read(lba, count)
        return self._call("read", operation, lba=lba, count=count)

    def write(self, lba, payload):
        self._live()
        if not self.mutation_gate or self.readonly:
            self.attempts["write"] += 1
            self._record("denied", op="write", lba=lba, reason="mutation gate closed")
            raise BackendError("mutation gate closed")
        valid_buffer = isinstance(payload, (bytes, bytearray, memoryview))
        length = (payload.nbytes if isinstance(payload, memoryview) else len(payload)) if valid_buffer else 0
        def operation():
            if not valid_buffer:
                raise BackendError("write requires a byte buffer")
            if not length or length % self.sector_bytes:
                raise BackendError("write requires whole sectors")
            self._range(lba, length // self.sector_bytes)
            return self._disk.write(lba, payload)
        fields = {"lba": lba, "bytes": length}
        if 0 < length <= self.max_transfer_bytes:
            fields["sha256"] = hashlib.sha256(bytes(payload)).hexdigest()
        return self._call("write", operation, **fields)

    def sync(self):
        return self._call("sync", self._disk.sync if self._disk is not None else lambda: None)

    def _release(self):
        failure = None
        for name in ("_disk", "_source"):
            disk = getattr(self, name, None)
            if disk is not None:
                try:
                    disk.close()
                except BaseException as error:
                    failure = failure or error
                finally:
                    setattr(self, name, None)
        if self._trace_fd is not None:
            os.close(self._trace_fd)
            self._trace_fd = None
        if failure is not None:
            raise failure

    def finish(self):
        if self._receipt is not None:
            return self._receipt
        if self.closed:
            raise BackendError("backend closed without final receipt")
        errors, child_state, child_sha, source_unchanged = [], None, None, False
        try:
            self._disk.close()
            self._disk = None
            try:
                # Never open writable merely to inspect an uncertain outcome.
                with VirtualDisk(self.path, readonly=True, sectors=self.sectors,
                    sector_bytes=self.sector_bytes, expected_uuid=self.source["uuid"]) as check:
                    child_state = check.state()
                    child_sha = _sha_fd(check.fd)
            except BaseException as error:
                errors.append("child inspection: " + str(error))
            try:
                source_unchanged = self._validate_source() == self.source_initial
            except BaseException as error:
                errors.append("source verification: " + str(error))
            if self.readonly and child_sha != self.initial_sha256:
                errors.append("readonly child bytes changed")
            self._receipt = {"schema": "si2-stock31-lower/1",
                "ok": self.fault is None and not errors and source_unchanged,
                "source": self.source, "source_unchanged": source_unchanged,
                "child": str(self.path), "child_sha256": child_sha,
                "child_state": child_state, "initial_state": self.initial_state,
                "initial_sha256": self.initial_sha256, "readonly": self.readonly,
                "mutation_gate": self.mutation_gate,
                "acknowledged_counts": dict(self.counts), "attempts": dict(self.attempts),
                "last_acknowledged_generation": self._last_generation,
                "fault": self.fault, "inspection_errors": errors,
                "trace": str(self.trace_path), "max_transfer_bytes": self.max_transfer_bytes,
                "scope": "offline host lower only; no physical NAND/FFX/NTM access"}
            self._record("finish", receipt=self._receipt)
            os.fsync(self._trace_fd)
            _sync_parent(self.trace_path)
            return self._receipt
        finally:
            self.closed = True
            self._release()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--child", required=True)
    parser.add_argument("--report", required=True)
    parser.add_argument("--trace")
    parser.add_argument("--prepare-only", action="store_true", required=True)
    args = parser.parse_args()
    report = _parent(args.report)
    # Reserve report before copying, so an existing result is never replaced.
    with report.open("x") as output:
        backend = Stock31Backend(args.child, trace_path=args.trace)
        receipt = backend.finish()
        json.dump(receipt, output, indent=2)
        output.write("\n")
        output.flush()
        os.fsync(output.fileno())
    print(json.dumps({"ok": receipt["ok"], "report": str(report),
                      "child": receipt["child"], "sha256": receipt["child_sha256"]}))
    return 0 if receipt["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
