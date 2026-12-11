#!/usr/bin/env python3
"""Exact, bounded-block file deltas for evidence; never modify either input.

This is a byte-preservation codec, not a storage transaction implementation.
The base remains an explicit SHA-256-pinned dependency. Pack verifies every
decoded target byte before atomically publishing the delta. Restore also
verifies the entire target before publishing a new file.
"""
import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path
import struct
import tempfile

MAGIC = b'PNFD0001'
BLOCK = 65536
MAX_BYTES = 1 << 40
HEADER = struct.Struct('<IIQQ32s32sI')
RECORD = struct.Struct('<II')


def require(condition, message):
    if not condition:
        raise ValueError(message)


def pin(path):
    h = hashlib.sha256()
    size = 0
    with Path(path).open('rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
            size += len(chunk)
    return dict(bytes=size, sha256=h.hexdigest())


def exact(stream, size):
    data = stream.read(size)
    require(len(data) == size, 'truncated delta')
    return data


def header(stream):
    require(exact(stream, 8) == MAGIC, 'wrong delta magic')
    block, mode, base_size, target_size, base_hash, target_hash, count = HEADER.unpack(exact(stream, HEADER.size))
    require(block == BLOCK and 0 <= mode <= 0o777, 'unsupported geometry or mode')
    require(base_size <= MAX_BYTES and target_size <= MAX_BYTES, 'file size bound exceeded')
    require(count <= (target_size + BLOCK - 1) // BLOCK, 'record count exceeds target')
    return dict(block_bytes=block, mode=mode,
        base=dict(bytes=base_size, sha256=base_hash.hex()),
        target=dict(bytes=target_size, sha256=target_hash.hex()), changed_blocks=count)


def decoded(base, delta, metadata):
    """Yield <=64 KiB chunks; neither target nor base is buffered in full."""
    with gzip.open(delta, 'rb') as stream, base.open('rb') as original:
        current = header(stream)
        require(current == metadata, 'delta header changed')
        pending = None
        previous = -1
        remaining = current['changed_blocks']
        total = current['target']['bytes']

        def next_record():
            nonlocal previous, remaining
            if not remaining:
                return None
            index, length = RECORD.unpack(exact(stream, RECORD.size))
            require(previous < index < (total + BLOCK - 1) // BLOCK, 'record order or index')
            require(length == min(BLOCK, total - index * BLOCK), 'record length mismatch')
            previous = index
            remaining -= 1
            return index, exact(stream, length)

        pending = next_record()
        for index in range((total + BLOCK - 1) // BLOCK):
            length = min(BLOCK, total - index * BLOCK)
            original.seek(index * BLOCK)
            if pending is not None and pending[0] == index:
                chunk = pending[1]
                pending = next_record()
            else:
                chunk = original.read(length)
                require(len(chunk) == length, 'unchanged block exceeds base')
            yield chunk
        require(pending is None and remaining == 0 and not stream.read(1), 'delta trailing data')


def verify(base, delta, target=None, output_stream=None):
    base = Path(base).resolve(strict=True)
    delta = Path(delta).resolve(strict=True)
    delta_before = pin(delta)
    with gzip.open(delta, 'rb') as stream:
        metadata = header(stream)
    require(pin(base) == metadata['base'], 'wrong base identity')
    h = hashlib.sha256()
    size = 0
    comparison = Path(target).open('rb') if target is not None else None
    try:
        for chunk in decoded(base, delta, metadata):
            if comparison:
                require(comparison.read(len(chunk)) == chunk, 'decoded bytes differ from target')
            if output_stream:
                output_stream.write(chunk)
            h.update(chunk)
            size += len(chunk)
        if comparison:
            require(not comparison.read(1), 'target has trailing data')
    finally:
        if comparison:
            comparison.close()
    require(dict(bytes=size, sha256=h.hexdigest()) == metadata['target'], 'target identity mismatch')
    require(pin(base) == metadata['base'], 'base changed during verification')
    require(pin(delta) == delta_before, 'delta changed during verification')
    return dict(schema='si34-exact-file-delta-verification/1', **metadata,
        delta=delta_before, decoded_target_hash_verified=True,
        compared_every_decoded_byte_to_source_target=target is not None,
        input_files_modified=False)


def temporary(output):
    output = Path(output).absolute()
    require(not os.path.lexists(output), 'output already exists')
    output.parent.mkdir(parents=True, exist_ok=True)
    fd, name = tempfile.mkstemp(prefix='.file-delta-', dir=output.parent)
    return output, fd, Path(name)


def sync_directory(path):
    """Persist a host evidence filename; this makes no guest-storage claim."""
    descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def pack(base, target, output):
    base, target = Path(base).resolve(strict=True), Path(target).resolve(strict=True)
    baseline, final = pin(base), pin(target)
    mode = target.stat().st_mode & 0o7777
    require(mode <= 0o777 and max(baseline['bytes'], final['bytes']) <= MAX_BYTES, 'mode/size bound')
    changed = []
    with base.open('rb') as old, target.open('rb') as new:
        for index in range((final['bytes'] + BLOCK - 1) // BLOCK):
            chunk = new.read(BLOCK)
            if old.read(len(chunk)) != chunk:
                changed.append(index)
    output, fd, partial = temporary(output)
    try:
        with os.fdopen(fd, 'wb') as raw:
            with gzip.GzipFile(filename='', mode='wb', fileobj=raw, compresslevel=6, mtime=0) as stream:
                stream.write(MAGIC + HEADER.pack(BLOCK, mode, baseline['bytes'], final['bytes'],
                    bytes.fromhex(baseline['sha256']), bytes.fromhex(final['sha256']), len(changed)))
                with target.open('rb') as new:
                    for index in changed:
                        new.seek(index * BLOCK)
                        chunk = new.read(min(BLOCK, final['bytes'] - index * BLOCK))
                        stream.write(RECORD.pack(index, len(chunk)))
                        stream.write(chunk)
            raw.flush()
            os.fsync(raw.fileno())
        report = verify(base, partial, target)
        require(pin(base) == baseline and pin(target) == final, 'input changed during pack')
        os.link(partial, output)
        sync_directory(output.parent)
        report['output'] = str(output)
        return report
    finally:
        partial.unlink(missing_ok=True)


def restore(base, delta, output):
    output, fd, partial = temporary(output)
    try:
        with os.fdopen(fd, 'wb') as stream:
            report = verify(base, delta, output_stream=stream)
            stream.flush()
            os.fsync(stream.fileno())
        require(pin(partial) == report['target'], 'written reconstruction differs')
        os.chmod(partial, report['mode'])
        os.link(partial, output)
        sync_directory(output.parent)
        report['output'] = str(output)
        report['written_reconstruction_hash_verified'] = True
        return report
    finally:
        partial.unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    packing = commands.add_parser('pack')
    packing.add_argument('--target', type=Path, required=True)
    packing.add_argument('--output', type=Path, required=True)
    verification = commands.add_parser('verify')
    verification.add_argument('--target', type=Path)
    restoring = commands.add_parser('restore')
    restoring.add_argument('--output', type=Path, required=True)
    for sub in (verification, restoring):
        sub.add_argument('--delta', type=Path, required=True)
    for sub in (packing, verification, restoring):
        sub.add_argument('--base', type=Path, required=True)
    args = parser.parse_args()
    if args.command == 'pack':
        report = pack(args.base, args.target, args.output)
    elif args.command == 'verify':
        report = verify(args.base, args.delta, args.target)
    else:
        report = restore(args.base, args.delta, args.output)
    print(json.dumps(report))


if __name__ == '__main__':
    main()
