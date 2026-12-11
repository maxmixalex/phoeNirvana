#!/usr/bin/env python3
"""Explicit original-identity to recovered-file resolver; never rewrites evidence.

This reader does not execute a model, restore a file, alter sys.path, or redirect
old readers. Callers pass it explicitly and retain historical JSON dictionaries.
"""
import copy
import hashlib
import json
import math
import os
from pathlib import Path, PurePosixPath
import re
import stat

SCHEMA = "si34-recovered-evidence-catalog/1"
SHA = re.compile(r"[0-9a-f]{64}\Z")
FIELDS = ("st_dev", "st_ino", "st_mode", "st_nlink", "st_size",
          "st_mtime_ns", "st_ctime_ns")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def exact(a, b):
    return json.dumps(a, sort_keys=True, separators=(",", ":"), allow_nan=False) == \
           json.dumps(b, sort_keys=True, separators=(",", ":"), allow_nan=False)


def identity(spec):
    require(type(spec) is dict, "pin must be an object")
    path, size, sha = (spec.get(k) for k in ("path", "bytes", "sha256"))
    require(type(path) is str and path and "\x00" not in path and "\\" not in path,
            "invalid logical path")
    require(str(PurePosixPath(path)) == path and ".." not in PurePosixPath(path).parts,
            "noncanonical logical path")
    require(type(size) is int and 0 <= size <= 1024 * 1024 * 1024, "invalid pinned size")
    require(type(sha) is str and SHA.fullmatch(sha), "invalid SHA256")
    return dict(path=path, bytes=size, sha256=sha)


def key(spec):
    p = identity(spec)
    return (p["path"], p["bytes"], p["sha256"])


def no_duplicate_keys(pairs):
    out = {}
    for name, value in pairs:
        require(name not in out, "duplicate JSON key")
        out[name] = value
    return out


def parse_json(data):
    def invalid_constant(value):
        raise ValueError("nonfinite JSON constant: " + value)
    def finite_float(token):
        value = float(token)
        require(math.isfinite(value), "nonfinite JSON number: " + token)
        return value
    return json.loads(data.decode("utf-8"), object_pairs_hook=no_duplicate_keys,
                      parse_constant=invalid_constant, parse_float=finite_float)


def file_read(spec, limit, keep=False):
    """Read one already-existing canonical regular file and prove stable EOF."""
    p = identity(spec)
    require(type(limit) is int and 0 <= p["bytes"] <= limit, "read limit exceeded")
    path = Path(p["path"])
    require(path.is_absolute() and path.resolve(strict=True) == path,
            "physical path must be canonical and absolute")
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode), "physical input is not a regular file")
    shape = lambda value: {name: getattr(value, name) for name in FIELDS}
    require(before.st_size == p["bytes"], "physical size mismatch")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    h, parts, count = hashlib.sha256(), [], 0
    try:
        require(shape(os.fstat(fd)) == shape(before), "input replaced before open")
        while True:
            block = os.read(fd, 1024 * 1024)
            if not block:
                break
            count += len(block)
            require(count <= p["bytes"], "input grew while reading")
            h.update(block)
            if keep:
                parts.append(block)
        require(count == p["bytes"] and h.hexdigest() == p["sha256"], "input bytes mismatch")
        require(shape(os.fstat(fd)) == shape(before) == shape(path.lstat()),
                "input changed while reading")
    finally:
        os.close(fd)
    return dict(p, stat=shape(before)), b"".join(parts) if keep else None


class EvidenceResolver:
    """One validation transaction. Missing mappings always fail closed."""
    def __init__(self, catalog_pin):
        self.catalog_pin = identity(catalog_pin)
        self.catalog_stat, data = file_read(self.catalog_pin, 16 * 1024 * 1024, True)
        record = parse_json(data)
        require(type(record) is dict and set(record) == {"schema", "entries"},
                "catalog fields")
        require(record["schema"] == SCHEMA and type(record["entries"]) is list,
                "catalog schema")
        self.entries, self.by_path, self.used, self.proofs = {}, {}, {}, {}
        for row in record["entries"]:
            require(type(row) is dict and set(row) == {"original", "recovered", "evidence"},
                    "catalog entry fields")
            original, recovered = identity(row["original"]), identity(row["recovered"])
            require(original["bytes"] == recovered["bytes"] and
                    original["sha256"] == recovered["sha256"], "content substitution")
            k = key(original)
            require(k not in self.entries, "duplicate original identity")
            require(type(row["evidence"]) is list and row["evidence"], "recovery evidence required")
            evidence = [identity(p) for p in row["evidence"]]
            self.entries[k] = dict(original=original, recovered=recovered, evidence=evidence)
            self.by_path.setdefault(original["path"], []).append(k)
        self.original_catalog_bytes = data

    def original_for_path(self, path):
        require(type(path) is str and len(self.by_path.get(path, [])) == 1,
                "missing or ambiguous historical path")
        return copy.deepcopy(self.entries[self.by_path[path][0]]["original"])

    def sibling(self, original, basename):
        require(type(basename) is str and PurePosixPath(basename).name == basename and
                basename not in ("", ".", ".."), "invalid sibling basename")
        return self.original_for_path(str(PurePosixPath(identity(original)["path"]).parent / basename))

    def _read(self, original, limit, keep):
        k = key(original)
        require(k in self.entries, "unresolved historical input: " + k[0])
        row = self.entries[k]
        for proof in row["evidence"]:
            pk = key(proof)
            if pk not in self.proofs:
                self.proofs[pk] = file_read(proof, 1024 * 1024 * 1024)[0]
        actual, data = file_read(row["recovered"], limit, keep)
        if k in self.used:
            require(exact(self.used[k]["actual"], actual), "input drift within transaction")
        self.used[k] = dict(original=copy.deepcopy(row["original"]), actual=actual,
                            evidence=copy.deepcopy(row["evidence"]))
        return data

    def verify(self, original, limit=1024 * 1024 * 1024):
        self._read(original, limit, False)
        return copy.deepcopy(self.used[key(original)])

    def read_bytes(self, original, limit=32 * 1024 * 1024):
        return self._read(original, limit, True)

    def read_json(self, original, limit=2 * 1024 * 1024):
        return parse_json(self.read_bytes(original, limit))

    def finish(self):
        """Recheck every used file, proof and catalog before any publication."""
        for row in self.used.values():
            actual = file_read(row["actual"], row["actual"]["bytes"])[0]
            require(exact(actual, row["actual"]), "used input changed before publication")
        for proof in self.proofs.values():
            actual = file_read(proof, proof["bytes"])[0]
            require(exact(actual, proof), "recovery evidence changed before publication")
        actual, data = file_read(self.catalog_pin, 16 * 1024 * 1024, True)
        require(exact(actual, self.catalog_stat) and data == self.original_catalog_bytes,
                "catalog changed before publication")
        return dict(schema="si34-recovered-evidence-read-set/1",
                    catalog=copy.deepcopy(self.catalog_stat),
                    inputs=[copy.deepcopy(v) for v in self.used.values()],
                    recovery_evidence=[copy.deepcopy(v) for v in self.proofs.values()],
                    historical_records_modified=False, model_executed=False)
