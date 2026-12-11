#!/usr/bin/env python3
"""Describe observed CM24 malloc lifetimes and no-fit branches, without guessing OOM."""
import argparse
from collections import Counter, defaultdict
import gzip
import json
from pathlib import Path
import struct

from verify_si2_runtime_state import Snapshot, pin, same_pin

RAW_SHA = '84fc9beb8e60ed643109bb264c8a538dc056142d425f3bf304d4919e5e3640bc'
MALLOC, RETURN, FREE = 0x10421120, 0x10421140, 0x104210e8
WRAPPER, NOFIT = 0x10329064, 0x103a9480


def inspect(run, raw):
    raw_pin = pin(raw)
    if raw_pin['sha256'] != RAW_SHA:
        raise ValueError('this observer requires the exact CM24 original raw')
    result = json.loads((run / 'result.json').read_text())
    summary = json.loads((run / 'summary.json').read_text())
    if summary != result['summary']:
        raise ValueError('summary/result differ')
    if not same_pin(pin(run / 'invocation.json'), result['invocation']):
        raise ValueError('invocation changed')
    snap_pin = pin(run / 'final.snp')
    expected = [p for p in result['artifacts'] if Path(p['path']).name == 'final.snp']
    if len(expected) != 1 or not same_pin(snap_pin, expected[0]):
        raise ValueError('snapshot differs from captured result')
    counts = {w['pc']: w for w in summary['pc_watches']}
    for pc in (MALLOC, RETURN, FREE):
        if pc not in counts or counts[pc]['records'] != counts[pc]['hits']:
            raise ValueError('missing or truncated malloc/free watch at ' + hex(pc))
    stack = defaultdict(list)
    active = {}
    allocations, frees, nofit, wrappers = [], [], [], []
    seen = Counter()
    unmatched_returns = []
    for line in gzip.open(run / 'trace.jsonl.gz', 'rt'):
        d = json.loads(line)
        if d.get('kind') != 'pc-watch':
            continue
        pc, r = d['pc'], d['registers']
        seen[pc] += 1
        if pc in (MALLOC, RETURN, FREE, NOFIT, WRAPPER) and d['ttbr'] != 0xa4004000:
            raise ValueError('watch uses an unexpected native TTBR')
        if pc == MALLOC:
            stack[r[13]].append(d)
        elif pc == RETURN:
            # Verified push {r4,r5,lr}; sub sp,#12. At the common return
            # instruction r4 is the result before `mov r0,r4` executes.
            key = r[13] + 24
            if not stack[key]:
                unmatched_returns.append(d['step'])
                continue
            e = stack[key].pop()
            er = e['registers']
            a = dict(entry_step=e['step'], return_step=d['step'],
                     requested_bytes=er[0], caller=hex(er[14]),
                     pointer=hex(r[4]), null_result=r[4] == 0,
                     observed_later_free=None)
            if r[4]:
                if r[4] in active:
                    a['same_pointer_previous_unfreed_observation'] = active[r[4]]['entry_step']
                active[r[4]] = a
            allocations.append(a)
        elif pc == FREE:
            f = dict(step=d['step'], pointer=hex(r[0]), caller=hex(r[14]))
            frees.append(f)
            if r[0] in active:
                active.pop(r[0])['observed_later_free'] = f
        elif pc == NOFIT:
            # DMCAllocate has retained pool r4, aligned size r8 and suspend r6.
            # This instruction runs immediately before setting status -32.
            nofit.append(dict(step=d['step'], pool=hex(r[4]),
                              aligned_requested_bytes=r[8], suspend=r[6],
                              raw_registers=[hex(x) for x in r]))
        elif pc == WRAPPER and r[0] >= 65536:
            wrappers.append(dict(step=d['step'], requested_bytes=r[0],
                                 caller=hex(r[14]), stack_pointer=hex(r[13])))
    for pc, w in counts.items():
        if seen[pc] != w['records']:
            raise ValueError('trace and summary watch count differ at ' + hex(pc))
    if unmatched_returns or any(stack.values()):
        raise ValueError('malloc entry/return pairing incomplete')
    s = Snapshot(run / 'final.snp', {'nand': 4232, 'arm': 204, 'cpu_events': 4})
    ram = b''.join(s.physical(0x10000000 + i, 65536)
                   for i in range(0, 32 << 20, 65536))
    s.finish()
    large = [a for a in allocations if a['requested_bytes'] >= 65536 or a['null_result']]
    for a in large:
        address = int(a['pointer'], 16)
        if not 0x10000010 <= address < 0x12000000:
            continue
        off = address - 0x10000000
        header = struct.unpack_from('<4I', ram, off - 16)
        a['endpoint_header_words'] = [hex(w) for w in header]
        a['endpoint_header_is_allocated_ps_block'] = (
            header[2] == 0 and header[3] == 0x11482568 and
            address <= header[0] <= 0x12000000)
        refs, pos = [], 0
        needle = struct.pack('<I', address)
        while True:
            pos = ram.find(needle, pos)
            if pos < 0:
                break
            if pos % 4 == 0:
                refs.append(pos + 0x10000000)
            pos += 1
        a['endpoint_aligned_pointer_occurrences'] = [hex(x) for x in refs]
        a['possible_320_by_240_objects'] = []
        for ref in refs:
            roff = ref - 0x10000000
            if roff >= 12 and roff + 8 <= len(ram):
                words = struct.unpack_from('<5I', ram, roff - 12)
                if words[0:2] == (320, 240):
                    a['possible_320_by_240_objects'].append(dict(
                        address=hex(ref-12), words=[hex(w) for w in words]))
    return dict(schema='si34-CM24-observed-malloc-lifecycle/1',
                result=pin(run / 'result.json'), trace=pin(run / 'trace.jsonl.gz'),
                final_snapshot=snap_pin, raw=raw_pin, tool=pin(__file__),
                prior_run_accepted=result['model_segment_accepted'],
                malloc_entries=seen[MALLOC], malloc_returns=seen[RETURN],
                free_entries=seen[FREE], all_watched_records_retained=True,
                malloc_null_results=sum(a['null_result'] for a in allocations),
                nofit_watch_complete=(NOFIT in counts and
                                      counts[NOFIT]['hits'] == counts[NOFIT]['records']),
                nofit_count=len(nofit), nofit=nofit,
                large_or_null_malloc_results=large, large_wrapper_entries=wrappers,
                limitations=[
                    'Only these native wrapper entries are instrumented; not every allocator API.',
                    'No free through this wrapper is not by itself proof of a leak.',
                    'Endpoint header describes the final owner; a freed pointer may have been reused.',
                    'Aligned pointer occurrences are not a validated object graph.',
                    'Guest instruction steps are not host wall time or guest nanoseconds.',
                    'No-fit records are real branch observations, not inferred from a dialog.',
                ])


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--run', type=Path, required=True)
    p.add_argument('--raw', type=Path, required=True)
    p.add_argument('--output', type=Path, required=True)
    a = p.parse_args()
    d = inspect(a.run.resolve(strict=True), a.raw.resolve(strict=True))
    a.output.parent.mkdir(parents=True, exist_ok=True)
    with a.output.open('x') as f:
        json.dump(d, f, indent=2)
        f.write('\n')
    print(json.dumps({k: d[k] for k in ('malloc_entries', 'free_entries',
                                      'malloc_null_results', 'nofit_count')}))


if __name__ == '__main__':
    main()
