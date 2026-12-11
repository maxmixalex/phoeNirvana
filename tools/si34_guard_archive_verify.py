#!/usr/bin/env python3
"""Verify the archive and reconstruct its evidence deltas entirely in memory.

The ordinary checkpoint verifier checks every archive object. This additional
check reads the actual archived bases and deltas, then uses the pinned codec
to recreate all omitted original files. No raw volume copy is written.
"""
import argparse
import gzip
import hashlib
import io
import json
from pathlib import Path
import tarfile

import checkpoint
import si34_file_delta as delta

MAX_BUFFERED = 192 << 20


class MemoryBase:
    def __init__(self, data):
        self.data = data

    def open(self, mode):
        delta.require(mode == 'rb', 'read-only memory base')
        return io.BytesIO(self.data)


def bytes_pin(data):
    return dict(bytes=len(data), sha256=hashlib.sha256(data).hexdigest())


def inspect(archive, source_root=None):
    archive = archive.resolve(strict=True)
    before = delta.pin(archive)
    verification = checkpoint.verify(archive)
    with tarfile.open(archive, 'r:xz') as tar:
        manifest = checkpoint.validate_manifest(json.loads(tar.extractfile('manifest.json').read()))
        logical = {row['path']: row for row in manifest['files']}
        recipe_row = logical['FILE-RECIPES.json']
        delta.require(recipe_row['bytes'] <= 4 << 20, 'recipe manifest too large')
        recipes_data = tar.extractfile('objects/' + recipe_row['sha256']).read()
    delta.require(bytes_pin(recipes_data) == {k: recipe_row[k] for k in ('bytes', 'sha256')}, 'recipe identity differs')
    recipes = json.loads(recipes_data)
    delta.require(recipes['schema'] == 'si34-save-guard-file-recipes/1', 'recipe schema')
    codec = recipes['codec_tool']
    delta.require(delta.pin(Path(delta.__file__)) == {k: codec[k] for k in ('bytes', 'sha256')}, 'loaded codec differs')
    delta.require(logical[codec['path']]['sha256'] == codec['sha256'], 'archived codec differs')
    names = set()
    for recipe in recipes['recipes']:
        for key in ('base', 'delta', 'target'):
            checkpoint.relative_name(recipe[key])
        delta.require(recipe['target'] not in names and recipe['target'] not in logical, 'duplicate/materialized delta target')
        names.add(recipe['target'])
    wanted_names = {r[key] for r in recipes['recipes'] for key in ('base', 'delta')}
    wanted_hashes = {logical[name]['sha256'] for name in wanted_names}
    expected_bytes = sum(manifest['objects'][digest] for digest in wanted_hashes)
    delta.require(expected_bytes <= MAX_BUFFERED, 'memory witness bound exceeded')
    objects = {}
    with tarfile.open(archive, 'r:xz') as tar:
        for member in tar:
            if member.name.startswith('objects/') and member.name[8:] in wanted_hashes:
                content = tar.extractfile(member).read()
                digest = member.name[8:]
                delta.require(bytes_pin(content) == dict(bytes=manifest['objects'][digest], sha256=digest), 'archived object differs')
                objects[digest] = content
    delta.require(set(objects) == wanted_hashes, 'missing base or delta')
    reports = []
    for recipe in recipes['recipes']:
        base = objects[logical[recipe['base']]['sha256']]
        encoded = objects[logical[recipe['delta']]['sha256']]
        with gzip.open(io.BytesIO(encoded), 'rb') as stream:
            metadata = delta.header(stream)
        expected = recipe['verification']
        delta.require(all(metadata[k] == expected[k] for k in metadata), 'encoded header/recipe differs')
        delta.require(bytes_pin(base) == metadata['base'], 'archived base differs')
        delta.require(bytes_pin(encoded) == expected['delta'], 'archived delta differs')
        source = source_root / recipe['target'] if source_root is not None else None
        if source:
            delta.require(delta.pin(source) == metadata['target'], 'original target changed')
        comparison = source.open('rb') if source else None
        h, size = hashlib.sha256(), 0
        try:
            for chunk in delta.decoded(MemoryBase(base), io.BytesIO(encoded), metadata):
                if comparison:
                    delta.require(comparison.read(len(chunk)) == chunk, 'archived reconstruction differs from original bytes')
                h.update(chunk)
                size += len(chunk)
            if comparison:
                delta.require(not comparison.read(1), 'original trailing bytes')
        finally:
            if comparison:
                comparison.close()
        delta.require(dict(bytes=size, sha256=h.hexdigest()) == metadata['target'], 'archived reconstruction hash differs')
        if source:
            delta.require(delta.pin(source) == metadata['target'], 'original target changed during witness')
        reports.append(dict(target=recipe['target'], original=metadata['target'],
            reconstructed_from_archived_base_and_delta=True,
            compared_every_byte_to_existing_original=source is not None))
    delta.require(delta.pin(archive) == before, 'archive changed')
    return dict(schema='si34-save-guard-archive-memory-restore-witness/1', archive=before,
        checkpoint_verification=verification, verified_delta_targets=reports,
        buffered_base_and_encoded_bytes=expected_bytes, memory_limit_bytes=MAX_BUFFERED,
        decoder_chunk_limit_bytes=delta.BLOCK, raw_output_files_written=0,
        all_archive_objects_verified=True, all_delta_targets_reconstructed=True,
        original_files_modified_or_deleted=False,
        tool=delta.pin(Path(__file__)), codec=delta.pin(Path(delta.__file__)))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--archive', type=Path, required=True)
    parser.add_argument('--source-root', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    report = inspect(args.archive, args.source_root)
    with args.output.open('x') as stream:
        json.dump(report, stream, indent=2)
        stream.write('\n')
    print(json.dumps(dict(output=str(args.output), reconstructed_targets=len(report['verified_delta_targets']),
        raw_outputs_written=0, all_archive_objects_verified=True)))


if __name__ == '__main__':
    main()
