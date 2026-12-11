#!/usr/bin/env python3
"""Recover exact passive CM32 RAM files from pinned PN0106 snapshots.

This preserves observed bytes only. A passive snapshot is NOT a qualified
snapshot/NAND resume pair. No guest, device, compiler or model is executed.
Inputs must be trusted, pinned evidence; output directories must be owned by
the caller without concurrent hostile mutation. Existing files are not replaced.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import secrets
import stat

from checkpoint import json_load, regular_open, relative_name, signature
import verify_si2_runtime_state as snapshot_module

CHUNK = 65536
RAM_BASE, RAM_BYTES = 0x10000000, 32 << 20
SIZES = {'nand': 4232, 'arm': 204, 'cpu_events': 4}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def file_pin(path):
    with regular_open(Path(path).absolute()) as stream:
        before = signature(os.fstat(stream.fileno()))
        h = hashlib.sha256()
        for block in iter(lambda: stream.read(CHUNK), b''):
            h.update(block)
        require(signature(os.fstat(stream.fileno())) == before, 'input changed')
    return dict(bytes=before[2], sha256=h.hexdigest(), mode=stat.S_IMODE(before[3]))


def validate_table(table):
    require(table.get('schema') == 'si34-passive-sample-ram-derivations/1', 'unknown derivation schema')
    require(table.get('ram_base') == RAM_BASE and table.get('ram_bytes') == RAM_BYTES,
            'unknown RAM geometry')
    require(table.get('structure_sizes') == SIZES and
            table.get('qualified_resumable_storage_pair') is False, 'unsupported scope/layout')
    rows = table.get('files')
    require(isinstance(rows, list) and rows and len(rows) <= 1024, 'invalid derivation count')
    names = set()
    for row in rows:
        require(set(row) == {'snapshot', 'target'}, 'unknown derivation fields')
        for kind in ('snapshot', 'target'):
            item = row[kind]
            require(isinstance(item, dict), 'invalid file record')
            relative_name(item['path'])
            require(type(item['bytes']) is int and item['bytes'] > 0 and
                    type(item['mode']) is int and 0 <= item['mode'] <= 0o777,
                    'invalid file size/mode')
            require(isinstance(item['sha256'], str) and len(item['sha256']) == 64 and
                    all(c in '0123456789abcdef' for c in item['sha256']), 'invalid SHA-256')
        require(row['target']['bytes'] == RAM_BYTES and
                row['snapshot']['bytes'] <= 256 << 20, 'unbounded input/output')
        require(row['target']['path'] not in names and
                row['target']['path'] != row['snapshot']['path'], 'duplicate/conflicting target')
        names.add(row['target']['path'])
    require(not names.intersection(row['snapshot']['path'] for row in rows), 'input/output path overlap')
    for name in names:
        parts = name.split('/')
        require(all('/'.join(parts[:i]) not in names for i in range(1, len(parts))),
                'target file/directory conflict')
    return rows


class PinnedReader:
    """Hash compressed input as gzip consumes it, with bounded retained reads."""
    def __init__(self, source, expected):
        self.source, self.expected = source, expected
        self.hash, self.count = hashlib.sha256(), 0

    def read(self, size=-1):
        size = CHUNK if size < 0 else min(size, CHUNK)
        data = self.source.read(size)
        self.count += len(data)
        require(self.count <= self.expected['bytes'], 'snapshot exceeds pinned size')
        self.hash.update(data)
        return data

    def tell(self):
        return self.count

    def finish(self):
        require(not self.read(1), 'snapshot has unread trailing bytes')
        require(self.count == self.expected['bytes'] and
                self.hash.hexdigest() == self.expected['sha256'], 'snapshot identity mismatch')


def derive_stream(source, row, comparison=None, output=None):
    """Consume one compressed snapshot; retain no complete RAM or image file."""
    reader = PinnedReader(source, row['snapshot'])
    snapshot = snapshot_module.Snapshot(reader, SIZES)
    h = hashlib.sha256()
    try:
        for offset in range(0, RAM_BYTES, CHUNK):
            data = snapshot.physical(RAM_BASE + offset, CHUNK)
            if comparison is not None:
                require(comparison.read(CHUNK) == data, 'derived RAM differs from original')
            if output is not None:
                require(output.write(data) == len(data), 'short output write')
            h.update(data)
        if comparison is not None:
            require(not comparison.read(1), 'original RAM has trailing bytes')
        snapshot.finish()  # Validates bounded remaining gzip stream and CRC.
        reader.finish()
    finally:
        snapshot.f.close()
    require(h.hexdigest() == row['target']['sha256'], 'derived RAM identity mismatch')
    return dict(path=row['target']['path'], bytes=RAM_BYTES, sha256=h.hexdigest(),
                mode=row['target']['mode'], compared_every_byte=comparison is not None,
                snapshot_sha256=reader.hash.hexdigest(), snapshot_layout=snapshot.layout,
                qualified_resumable_storage_pair=False)


def output_parent(path):
    """Open/create directories without following symlinks; return a held parent."""
    path = Path(path).absolute()
    parts = path.parts[1:]
    require(parts and all(p not in ('', '.', '..') for p in parts), 'unsafe output path')
    parent = os.open('/', os.O_RDONLY | os.O_DIRECTORY)
    try:
        for part in parts[:-1]:
            try:
                os.mkdir(part, 0o700, dir_fd=parent)
            except FileExistsError:
                pass
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
            os.close(parent)
            parent = child
        return parent, parts[-1]
    except BaseException:
        os.close(parent)
        raise


def restore_one(snapshot_path, row, output_path):
    parent, name = output_parent(output_path)
    temporary = '.sample-ram-' + secrets.token_hex(16)
    published = False
    try:
        require(not os.path.lexists(output_path), 'output already exists')
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                     0o600, dir_fd=parent)
        with os.fdopen(fd, 'wb') as output, regular_open(Path(snapshot_path).absolute()) as source:
            before = signature(os.fstat(source.fileno()))
            require(stat.S_IMODE(before[3]) == row['snapshot']['mode'], 'snapshot mode differs')
            result = derive_stream(source, row, output=output)
            require(signature(os.fstat(source.fileno())) == before, 'snapshot changed')
            os.fchmod(output.fileno(), row['target']['mode'])
            output.flush()
            os.fsync(output.fileno())
        os.link(temporary, name, src_dir_fd=parent, dst_dir_fd=parent, follow_symlinks=False)
        published = True  # Exclusive publication; an existing name fails above.
        os.fsync(parent)
        result['output_created'] = str(Path(output_path).absolute())
        return result
    except BaseException:
        if published:
            os.unlink(name, dir_fd=parent)
        raise
    finally:
        try:
            os.unlink(temporary, dir_fd=parent)
        except FileNotFoundError:
            pass
        os.close(parent)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--table', type=Path, required=True)
    parser.add_argument('--root', type=Path, required=True, help='restored checkpoint tree')
    parser.add_argument('--output-root', type=Path, help='new RAM targets; existing targets refused')
    parser.add_argument('--compare-root', type=Path, help='optional original tree for byte comparison')
    parser.add_argument('--report', type=Path)
    args = parser.parse_args()
    require(not (args.output_root and args.compare_root), 'choose restore or comparison')
    with regular_open(args.table.absolute()) as stream:
        table = json_load(stream.read(4 << 20))
        require(not stream.read(1), 'oversize derivation table')
    rows = validate_table(table)
    actual_decoder = file_pin(snapshot_module.__file__)
    require(all(actual_decoder[k] == table['snapshot_decoder'][k] for k in ('bytes', 'sha256')),
            'Snapshot decoder differs from recipe')
    results = []
    for row in rows:
        source = args.root / row['snapshot']['path']
        if args.output_root:
            results.append(restore_one(source, row, args.output_root / row['target']['path']))
        else:
            with regular_open(source.absolute()) as stream:
                before = signature(os.fstat(stream.fileno()))
                require(stat.S_IMODE(before[3]) == row['snapshot']['mode'], 'snapshot mode differs')
                if args.compare_root:
                    with regular_open((args.compare_root / row['target']['path']).absolute()) as comparison:
                        original = signature(os.fstat(comparison.fileno()))
                        require(original[2] == RAM_BYTES and stat.S_IMODE(original[3]) == row['target']['mode'],
                                'comparison size/mode differs')
                        result = derive_stream(stream, row, comparison=comparison)
                        require(signature(os.fstat(comparison.fileno())) == original, 'comparison changed')
                else:
                    result = derive_stream(stream, row)
                require(signature(os.fstat(stream.fileno())) == before, 'snapshot changed')
                results.append(result)
    report = dict(schema='si34-passive-sample-ram-restoration/1', passed=True, files=results,
                  derived_bytes=len(results) * RAM_BYTES, retained_chunk_bytes=CHUNK,
                  qualified_resumable_storage_pair=False, new_guest_execution=False)
    if args.report:
        with args.report.open('x') as stream:
            json.dump(report, stream, indent=2)
            stream.write('\n')
    print(json.dumps(report))


if __name__ == '__main__':
    main()
