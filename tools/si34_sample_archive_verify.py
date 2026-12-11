#!/usr/bin/env python3
"""Stream-verify checkpoint objects and omitted passive RAM derivations.

Optional source plans compare every preserved/derived byte with originals.
No raw media, RAM target, guest or executable is created or run.
"""
import argparse
import contextlib
import hashlib
import json
import os
from pathlib import Path
import stat
import tarfile

import checkpoint
import si34_sample_ram_restore as ram


class ComparedReader:
    def __init__(self, source, comparisons):
        self.source, self.comparisons, self.count = source, comparisons, 0

    def read(self, size=-1):
        data = self.source.read(ram.CHUNK if size < 0 else min(size, ram.CHUNK))
        self.count += len(data)
        for stream in self.comparisons:
            ram.require(stream.read(len(data)) == data, 'archive bytes differ from source')
        return data

    def tell(self):
        return self.count


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--archive', type=Path, required=True)
    parser.add_argument('--derivations', type=Path, required=True)
    parser.add_argument('--original-manifest', type=Path, required=True)
    parser.add_argument('--source-plan', type=Path)
    parser.add_argument('--original-plan', type=Path)
    parser.add_argument('--report', type=Path, required=True)
    args = parser.parse_args()
    ram.require(bool(args.source_plan) == bool(args.original_plan), 'both source plans required')
    before = ram.file_pin(args.archive)
    cas = checkpoint.verify(args.archive)
    table = checkpoint.json_load(args.derivations.read_bytes())
    derivations = ram.validate_table(table)
    decoder = ram.file_pin(ram.snapshot_module.__file__)
    ram.require(all(decoder[k] == table['snapshot_decoder'][k] for k in ('bytes', 'sha256')),
                'wrong Snapshot decoder')
    original = checkpoint.validate_manifest(checkpoint.json_load(args.original_manifest.read_bytes()))
    original_rows = {x['path']: x for x in original['files']}
    derived = {x['target']['path']: x for x in derivations}
    ram.require(all(original_rows.get(k) == row['target'] for k, row in derived.items()),
                'derived targets do not exactly preserve original metadata')
    sources, original_sources = {}, {}
    if args.source_plan:
        sources = {x['path']:x['source'] for x in checkpoint.json_load(args.source_plan.read_bytes())['files']}
        original_sources = {x['path']:x['source'] for x in checkpoint.json_load(args.original_plan.read_bytes())['files']}
    compared_files, compared_bytes, derived_results, seen = 0, 0, [], set()
    with checkpoint.regular_open(args.archive.absolute()) as raw:
        with tarfile.open(fileobj=raw, mode='r|xz') as archive:
            first = archive.next()
            ram.require(first.name == 'manifest.json', 'manifest absent')
            manifest = checkpoint.validate_manifest(checkpoint.json_load(archive.extractfile(first).read()))
            records = {x['path']:x for x in manifest['files']}
            ram.require(not set(derived).intersection(records), 'derived RAM still stored as logical objects')
            ram.require(all(row['target']['sha256'] not in manifest['objects'] for row in derivations),
                        'derived RAM object was not omitted')
            for path, row in original_rows.items():
                ram.require((path not in records and path in derived) or records.get(path) == row,
                            'original file omitted or metadata changed: ' + path)
            for row in derivations:
                ram.require(records.get(row['snapshot']['path']) == row['snapshot'], 'snapshot metadata changed')
            for path, input_path in [('DERIVED-RAM.json', args.derivations),
                                     ('r1-pack-records/EVIDENCE-MANIFEST.json', args.original_manifest)]:
                p = ram.file_pin(input_path)
                ram.require(all(records[path][k] == p[k] for k in ('bytes', 'sha256', 'mode')),
                            'verification metadata differs from archive')
            groups = {}
            for row in manifest['files']:
                groups.setdefault(row['sha256'], []).append(row)
            recipes = {}
            for row in derivations:
                key = row['snapshot']['sha256']
                ram.require(key not in recipes, 'duplicate snapshot derivation object unsupported')
                recipes[key] = row
            for member in archive:
                if member is first:
                    continue
                digest = manifest['restore']['sha256'] if member.name == 'restore.py' else member.name[8:]
                expected_size = manifest['restore']['bytes'] if member.name == 'restore.py' else manifest['objects'][digest]
                logical = groups.get(digest, [])
                with contextlib.ExitStack() as stack:
                    comparisons, signatures = [], []
                    if sources:
                        for row in logical:
                            source = stack.enter_context(checkpoint.regular_open(sources[row['path']]))
                            sig = checkpoint.signature(os.fstat(source.fileno()))
                            ram.require(sig[2] == row['bytes'] and stat.S_IMODE(sig[3]) == row['mode'],
                                        'source size/mode differs: ' + row['path'])
                            comparisons.append(source)
                            signatures.append((source, sig))
                    reader = ComparedReader(archive.extractfile(member), comparisons)
                    if digest in recipes:
                        row = recipes[digest]
                        target = None
                        if original_sources:
                            target = stack.enter_context(checkpoint.regular_open(original_sources[row['target']['path']]))
                            sig = checkpoint.signature(os.fstat(target.fileno()))
                            ram.require(sig[2] == ram.RAM_BYTES and stat.S_IMODE(sig[3]) == row['target']['mode'],
                                        'original RAM size/mode differs')
                            signatures.append((target, sig))
                        derived_results.append(ram.derive_stream(reader, row, comparison=target))
                    else:
                        h = hashlib.sha256()
                        for chunk in iter(lambda: reader.read(ram.CHUNK), b''):
                            h.update(chunk)
                        ram.require(h.hexdigest() == digest, 'archive object changed')
                    ram.require(reader.count == expected_size, 'archive object length changed')
                    for source, sig in signatures:
                        ram.require(not source.read(1) and checkpoint.signature(os.fstat(source.fileno())) == sig,
                                    'source changed or has trailing bytes')
                    if sources:
                        compared_files += len(logical)
                        compared_bytes += sum(x['bytes'] for x in logical)
                    seen.update(x['path'] for x in logical)
    ram.require(seen == set(records) and len(derived_results) == len(derivations), 'incomplete restoration')
    ram.require(ram.file_pin(args.archive) == before, 'archive changed')
    original_bytes = sum(x['bytes'] for x in original['files'])
    report = dict(schema='si34-sample-derived-archive-verification/1', passed=True,
                  archive=dict(path=str(args.archive), **before), checkpoint=cas,
                  logical_archive_files_verified=len(records), logical_archive_source_files_compared=compared_files,
                  logical_archive_source_bytes_compared=compared_bytes,
                  original_logical_files_restorable=len(original_rows),
                  original_logical_bytes_restorable=original_bytes,
                  every_original_logical_byte_compared=bool(sources),
                  original_modes_exactly_preserved=True, derived_ram_files=derived_results,
                  derived_ram_bytes=sum(x['bytes'] for x in derived_results),
                  omitted_ram_objects_absent=all(x not in records for x in derived),
                  retained_chunk_bytes=ram.CHUNK, raw_or_ram_outputs_created=0,
                  new_guest_or_hardware_execution=False, qualified_sample_storage_pairs=False,
                  tool=ram.file_pin(__file__), restorer=ram.file_pin(ram.__file__),
                  snapshot_decoder=decoder)
    with args.report.open('x') as stream:
        json.dump(report, stream, indent=2)
        stream.write('\n')
    print(json.dumps({k:v for k,v in report.items() if k != 'derived_ram_files'}))


if __name__ == '__main__':
    main()
