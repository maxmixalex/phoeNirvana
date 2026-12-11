#!/usr/bin/env python3
"""Compare two ended ordinary UI segments without executing or changing state."""
import argparse
import gzip
import hashlib
import json
from pathlib import Path

from si34_compact_pair import verify_pair, SCHEMA
from si34_lifecycle_stock import pin, save


def compare(ordinary, compact, base):
    proofs = [verify_pair(p, base) for p in (ordinary, compact)]
    results = [json.loads(Path(p).read_text()) for p in (ordinary, compact)]
    plans = [json.loads(Path(r['plan']['path']).read_text()) for r in results]
    if results[0]['schema'] != 'si34-ordinary-lifecycle-segment/1' or results[1]['schema'] != SCHEMA:
        raise ValueError('one original and one reviewed compact endpoint required')
    if plans[0]['actions'] != plans[1]['actions'] or any(
            results[0]['inputs'][k] != results[1]['inputs'][k]
            for k in ('parent', 'snapshot', 'actions', 'binary', 'boot1', 'fixed_time')):
        raise ValueError('same exact parent, actions and native execution inputs required')
    if any(plans[0]['actions'].get(k) for k in ('send', 'get', 'list', 'mkdir')):
        raise ValueError('comparison is scoped to ordinary UI segments')
    paths = [Path(p['snapshot']['path']) for p in proofs]
    digests = [hashlib.sha256(), hashlib.sha256()]
    equal = True; count = 0; host_paths = []
    with gzip.open(paths[0], 'rb') as a, gzip.open(paths[1], 'rb') as b:
        headers = [s.read(1064) for s in (a, b)]
        for index, header in enumerate(headers):
            if len(header) != 1064: raise ValueError('incomplete original snapshot header')
            host_paths.append(header[520:1032].split(b'\0')[0].decode())
            digests[index].update(header[:520] + header[1032:])
        equal &= headers[0][:520] == headers[1][:520] and headers[0][1032:] == headers[1][1032:]
        count += 552
        while True:
            chunks = [s.read(65536) for s in (a, b)]
            equal &= chunks[0] == chunks[1]
            if not any(chunks): break
            count += len(chunks[0])
            for digest, data in zip(digests, chunks): digest.update(data)
    summaries = [{k:v for k,v in r['summary'].items() if k != 'host_elapsed_ns'} for r in results]
    summary_differences = sorted(k for k in set(summaries[0]) | set(summaries[1])
                                 if summaries[0].get(k) != summaries[1].get(k))
    frame_sets = []
    for path in (ordinary, compact):
        directory = Path(path).parent
        frame_sets.append({str(p.relative_to(directory)): pin(p)
                           for p in sorted(directory.rglob('*.ppm'))})
    frames_equal = set(frame_sets[0]) == set(frame_sets[1]) and all(
        Path(frame_sets[0][k]['path']).read_bytes() == Path(frame_sets[1][k]['path']).read_bytes()
        for k in frame_sets[0])
    with Path(proofs[0]['delta']['path']).open('rb') as a, Path(proofs[1]['delta']['path']).open('rb') as b:
        delta_equal = True
        while True:
            x, y = a.read(65536), b.read(65536); delta_equal &= x == y
            if not x and not y: break
    unchanged = all(pin(p['result']['path']) == p['result'] and
                    pin(p['snapshot']['path']) == p['snapshot'] and
                    pin(p['delta']['path']) == p['delta'] for p in proofs)
    NAND_equal = proofs[0]['logical_media'] == proofs[1]['logical_media']
    return dict(schema='si34-compact-ordinary-execution-comparison/1',
        passed=bool(equal and not summary_differences and frames_equal and delta_equal and NAND_equal and unchanged),
        inputs=proofs, tool=pin(__file__), same_exact_parent_and_actions=True,
        entire_serialized_machine_bytes_equal=equal, compared_serialized_bytes=count,
        compared_serialized_sha256=[d.hexdigest() for d in digests],
        excluded_snapshot_field=dict(offset=520, bytes=512, field='native host flash filename', values=host_paths),
        summary_equal_except_host_elapsed_ns=not summary_differences, summary_differences=summary_differences,
        frames_every_byte_equal=frames_equal, frames=frame_sets, cumulative_delta_every_byte_equal=delta_equal,
        complete_NAND_equal=NAND_equal, inputs_unchanged=unchanged,
        raw_NAND_created_by_compact=Path(compact).parent.joinpath('media.raw').exists(),
        guest_execution=False, physical_execution=False,
        limitation='One same-parent ordinary idle segment; not application, power or physical-hardware qualification.')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('ordinary', 'compact', 'base', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    if args.output.exists(): raise ValueError('new comparison report required')
    result = compare(args.ordinary, args.compact, args.base); save(args.output, result)
    print(json.dumps({k:result[k] for k in ('passed', 'entire_serialized_machine_bytes_equal',
          'summary_equal_except_host_elapsed_ns', 'frames_every_byte_equal', 'complete_NAND_equal')}))
    return 0 if result['passed'] else 1


if __name__ == '__main__': raise SystemExit(main())
