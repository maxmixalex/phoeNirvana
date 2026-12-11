#!/usr/bin/env python3
"""Validate passive PN0106 sample RAM and inspect native pool invariants."""
import argparse
import gzip
import json
from pathlib import Path
from si34_memory_pressure import pool_list
from si34_reset_memory import RAM
from verify_si2_runtime_state import Snapshot, observe_pools, pin, same_pin


def inspect(run):
    result = json.loads((run / 'result.json').read_text())
    artifacts = {Path(a['path']).name: a for a in result['artifacts']}
    trace = run / 'trace.jsonl.gz'
    observations = {}
    for line in gzip.open(trace, 'rt'):
        d = json.loads(line)
        if d.get('kind') == 'observed-sample':
            observations[d['index']] = d
    samples = []
    for metadata in sorted(run.glob('sample-*.json')):
        stem = metadata.with_suffix('')
        paths = [metadata, Path(str(stem)+'.ram.bin'), Path(str(stem)+'.snp')]
        pins = [pin(p) for p in paths]
        for p, actual in zip(paths[1:], pins[1:]):
            if p.name not in artifacts or not same_pin(actual, artifacts[p.name]):
                raise ValueError('sample differs from captured run: ' + p.name)
        m = json.loads(metadata.read_text())
        index = int(metadata.stem.rsplit('-', 1)[1])
        observed = observations.get(index)
        if (not observed or observed['applied_ns'] != m['applied_ns'] or
            observed['requested_ns'] != m['requested_ns'] or observed['step'] != m['instructions']):
            raise ValueError('sample metadata/trace disagree')
        pinned_metadata = metadata.name in artifacts
        if pinned_metadata and not same_pin(pins[0], artifacts[metadata.name]):
            raise ValueError('sample metadata differs from run pin')
        data = paths[1].read_bytes()
        if len(data) != 32 << 20 or m['ram_mib'] != 32 or not m['checkpoint']:
            raise ValueError('not a CM32 passive RAM sample')
        s = Snapshot(paths[2], {'nand': 4232, 'arm': 204, 'cpu_events': 4})
        for offset in range(0, len(data), 65536):
            if s.physical(0x10000000+offset, 65536) != data[offset:offset+65536]:
                raise ValueError('snapshot and sample RAM disagree')
        s.finish()
        ram = RAM(data)
        samples.append(dict(pins=pins, metadata=m, metadata_matches_trace=True,
                            metadata_pinned_by_original_run=pinned_metadata,
                            snapshot_ram_equal=True,
                            native_pools=[pool_list(ram, p) for p in observe_pools(ram)['pools']],
                            qualified_resumable_storage_pair=False))
    if not samples:
        raise ValueError('no passive samples')
    return dict(schema='si34-CM32-passive-native-pool-samples/1', result=pin(run/'result.json'), trace=pin(trace),
                samples=samples, tool=pin(__file__),
                pool_observer=pin(Path(__file__).with_name('si34_memory_pressure.py')),
                observations_change_guest_memory=False,
                limits=['Timing samples can land inside allocator updates; failures need instruction context.',
                        'A sample snapshot has no independently captured paired volume resume certificate.',
                        'Total free and largest free are withheld when invariants fail.'])


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--run', type=Path, required=True)
    p.add_argument('--output', type=Path, required=True)
    a = p.parse_args()
    d = inspect(a.run.resolve(strict=True))
    a.output.parent.mkdir(parents=True, exist_ok=True)
    with a.output.open('x') as f:
        json.dump(d, f, indent=2)
        f.write('\n')
    print(json.dumps([dict(ns=s['metadata']['applied_ns'],
        **{k:p[k] for k in ('validated_total_free_payload','validated_largest_free_payload','errors')})
        for s in d['samples'] for p in s['native_pools'] if p['descriptor']['name']=='PSMEM']))


if __name__ == '__main__':
    main()
