#!/usr/bin/env python3
"""Flatten completed ordinary NAND caches onto one retained cold image.

Every byte must reconstruct from the cold image plus the already archived model
delta. Pruning removes only verified materialized caches. Observations, snapshots,
audit logs, deltas, the cold image and archive remain intact. No guest runs here.
"""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import struct

from si34_lifecycle_stock import apply_delta, pin, save

BLOCK = 2112 * 64
TOTAL = BLOCK * 1024


def require(ok, message):
    if not ok:
        raise ValueError(message)


def blocks(path):
    with path.open('rb') as stream:
        require(stream.read(8) == b'PNDELTA1', 'model delta signature')
        header = stream.read(16)
        require(len(header) == 16, 'model delta header')
        page, pages, shift, count = struct.unpack('<4I', header)
        require((page, pages, shift) == (2112, 65536, 6) and count <= 1024, 'model delta geometry')
        previous = -1
        for _ in range(count):
            number = stream.read(4)
            require(len(number) == 4, 'model delta block number')
            index = struct.unpack('<I', number)[0]
            require(previous < index < 1024, 'model delta order')
            previous = index
            data = stream.read(BLOCK)
            require(len(data) == BLOCK, 'model delta block length')
            yield index, data
        require(not stream.read(1), 'model delta trailing data')


def verify_flat(base, delta, target):
    iterator = iter(blocks(delta))
    current = next(iterator, None)
    digest = hashlib.sha256()
    with base.open('rb') as original, target.open('rb') as actual:
        for index in range(1024):
            data = original.read(BLOCK)
            require(len(data) == BLOCK, 'cold image truncated')
            if current is not None and current[0] == index:
                data = current[1]
                current = next(iterator, None)
            require(actual.read(BLOCK) == data, 'flat reconstruction differs: ' + str(target))
            digest.update(data)
        require(current is None and not original.read(1) and not actual.read(1), 'NAND bounds')
    return dict(bytes=TOTAL, sha256=digest.hexdigest())


def compact(a):
    workspace = a.workspace.resolve(strict=True)
    graph = json.loads(a.graph.read_text())
    manifest = json.loads(a.manifest.read_text())
    require(graph['schema'] == 'si34-ordinary-exact-restoration-graph/1', 'graph schema')
    require(manifest['schema'] == 'phoe-content-checkpoint/1', 'archive manifest schema')
    archived = {r['path']: r for r in manifest['files']}

    def retained(row):
        require(pin(row['path']) == row, 'input bytes changed: ' + row['path'])
        relative = str(Path(row['path']).relative_to(workspace))
        record = archived.get(relative)
        require(record and all(record[k] == row[k] for k in ('sha256', 'bytes')),
                'dependency absent from retained archive: ' + relative)

    parent = json.loads(Path(graph['cold_parent']).read_text())
    base = parent['paired_state']['media']
    retained(base)
    require(base['bytes'] == TOTAL and not Path(base['path']).stat().st_mode & 0o222,
            'immutable cold image required')
    rows = []
    for step in graph['steps']:
        result_pin = pin(step['result'])
        retained(result_pin)
        result = json.loads(Path(step['result']).read_text())
        require(result['accepted'] and result['paired_state']['media'] == step['media'],
                'completed paired media required')
        media = step['media']
        require(pin(media['path']) == media, 'materialized media changed')
        require(not Path(media['path']).stat().st_mode & 0o222, 'immutable completed media required')
        delta = pin(step['model_media_delta'])
        retained(delta)
        exact = verify_flat(Path(base['path']), Path(delta['path']), Path(media['path']))
        require(all(exact[k] == media[k] for k in exact), 'flat reconstruction hash')
        rows.append(dict(result=result_pin, media=media, delta=delta,
                         every_byte_compared=True, cache_removed=False))
    receipt = dict(schema='si34-ordinary-flat-media-cache/1', cold_base=base,
                   graph=pin(a.graph), archive_manifest=pin(a.manifest),
                   persistent_archive_id=a.archive_id, files=rows,
                   no_snapshot_or_guest_mutation=True, tool=pin(__file__))
    require(not a.output.exists(), 'new receipt path required')
    save(a.output, receipt)
    if a.prune:
        for row in rows:
            if row['media']['sha256'] == base['sha256']:
                continue
            retained(row['delta'])
            require(pin(row['media']['path']) == row['media'], 'cache changed before removal')
            Path(row['media']['path']).unlink()
            row['cache_removed'] = True
            save(a.output, receipt)
    print(json.dumps(dict(verified=len(rows), removed=sum(r['cache_removed'] for r in rows),
                          receipt=str(a.output.resolve()))))


def restore(a):
    receipt = json.loads(a.receipt.read_text())
    require(receipt['schema'] == 'si34-ordinary-flat-media-cache/1', 'receipt schema')
    matches = [r for r in receipt['files'] if Path(r['media']['path']).parent.name == a.name]
    require(len(matches) == 1, 'one exact named segment required')
    row = matches[0]
    for item in (receipt['cold_base'], row['delta']):
        require(pin(item['path']) == item, 'restore dependency changed')
    target = a.output.resolve()
    require(not target.exists(), 'restore refuses existing output')
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(receipt['cold_base']['path'], target)
    report = apply_delta(target, Path(row['delta']['path']))
    require(all(report['after'][k] == row['media'][k] for k in ('bytes', 'sha256')),
            'restored media differs')
    target.chmod(0o444)
    print(json.dumps(dict(restored=pin(target), segment=a.name)))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='command', required=True)
    p = sub.add_parser('compact')
    for name in ('workspace', 'graph', 'manifest', 'output'):
        p.add_argument('--' + name, type=Path, required=True)
    p.add_argument('--archive-id', required=True)
    p.add_argument('--prune', action='store_true')
    p = sub.add_parser('restore')
    p.add_argument('--receipt', type=Path, required=True)
    p.add_argument('--name', required=True)
    p.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    (compact if args.command == 'compact' else restore)(args)


if __name__ == '__main__':
    main()
