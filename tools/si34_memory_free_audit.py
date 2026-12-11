#!/usr/bin/env python3
"""Audit observed CM24 cleanup calls and repeated successful native frees."""
import argparse
from collections import Counter, defaultdict
import gzip
import json
from pathlib import Path
import struct
from verify_si2_runtime_state import pin, same_pin
from si34_memory_lifecycle import RAW_SHA

ENTRY, RETURN, ALLOCATE = 0x103a8eec, 0x103a9058, 0x103a9404
COUNTER_REGISTERS = {0x103a8f74: (14, 10), 0x103a9014: (0, 2),
                     0x103a9068: (2, 1), 0x103a91b8: (8, 7)}

def inspect(run, raw):
    if pin(raw)['sha256'] != RAW_SHA:
        raise ValueError('exact CM24 original raw required')
    image = raw.read_bytes()
    result = json.loads((run/'result.json').read_text())
    summary = json.loads((run/'summary.json').read_text())
    if summary != result['summary'] or not same_pin(pin(run/'invocation.json'), result['invocation']):
        raise ValueError('run result binding differs')
    counts = {w['pc']: w for w in summary['pc_watches']}
    required = {ENTRY, RETURN, ALLOCATE, 0x10364504, 0x10364580, 0x103a8f34,
                0x10421120, 0x10421140, *COUNTER_REGISTERS}
    # 0x103a91b8 is also a hot instruction in private stock 3.1 and its
    # optional merge-counter watch can truncate. The causal 0x103a8f74 store
    # and all allocator entries/returns must still be complete.
    for pc in required - {0x103a91b8,0x10421120,0x10421140}:
        if pc not in counts or counts[pc]['hits'] != counts[pc]['records']:
            raise ValueError('missing/truncated watch: '+hex(pc))
    malloc_complete=all(pc in counts and counts[pc]['hits']==counts[pc]['records']
                        for pc in (0x10421120,0x10421140))
    active, mallocs, cleanup_active = defaultdict(list), defaultdict(list), defaultdict(list)
    frees, cleanup, allocation_entries, allocation_returns = [], [], [], []
    seen, native = Counter(), Counter()
    for line in gzip.open(run/'trace.jsonl.gz', 'rt'):
        d = json.loads(line)
        if d.get('kind') != 'pc-watch': continue
        pc, r = d['pc'], d['registers']; seen[pc] += 1
        # Same VA in the private 3.1 address space denotes different code.
        if d['ttbr'] != 0xa4004000: continue
        native[pc] += 1
        if pc in required and d['opcode'] != struct.unpack_from('<I', image, pc-0x10000000)[0]:
            raise ValueError('watched instruction differs from pinned original: '+hex(pc))
        if pc == 0x10364504:
            c=dict(step=d['step'], object=hex(r[0]), caller=hex(r[14]), stack_pointer=hex(r[13]))
            cleanup.append(c);cleanup_active[r[13]].append(c)
        elif pc == 0x10364580:
            if not cleanup_active[r[13]+8]:raise ValueError('cleanup return pairing')
            cleanup_active[r[13]+8].pop()['return_step']=d['step']
        elif pc == ALLOCATE:
            allocation_entries.append(dict(step=d['step'], pool=hex(r[0]), requested_bytes=r[2]))
        elif pc == 0x10421120 and malloc_complete:
            mallocs[r[13]].append(d)
        elif pc == 0x10421140 and malloc_complete:
            if not mallocs[r[13]+24]: raise ValueError('malloc return pairing')
            e = mallocs[r[13]+24].pop()
            allocation_returns.append(dict(step=d['step'], requested_bytes=e['registers'][0],
                                           pointer=hex(r[4]), caller=hex(e['registers'][14])))
        elif pc == ENTRY:
            e = dict(entry_step=d['step'], pointer=hex(r[0]), stack_pointer=hex(r[13]), counter_stores=[])
            active[r[13]].append(e); frees.append(e)
        elif pc == RETURN:
            if not active[r[13]+48]: raise ValueError('native free return pairing')
            e = active[r[13]+48].pop(); e.update(return_step=d['step'], return_status=hex(r[0]))
        elif pc in COUNTER_REGISTERS and active[r[13]+48]:
            before, after = COUNTER_REGISTERS[pc]
            active[r[13]+48][-1]['counter_stores'].append(dict(step=d['step'], pc=hex(pc),
                opcode=hex(d['opcode']), destination=hex(r[6]+0x2c),
                before=r[before], after=r[after], delta=r[after]-r[before]))
        elif pc == 0x103a8f34 and active[r[13]+48]:
            active[r[13]+48][-1]['marked_free'] = dict(step=d['step'], pc=hex(pc),
                destination=hex(r[3]+8), value=r[7])
    if any(active.values()) or any(mallocs.values()) or any(cleanup_active.values()):
        raise ValueError('incomplete native allocator/cleanup call')
    for pc, count in counts.items():
        if seen[pc] != count['records']: raise ValueError('trace/summary count differs')
    previous, duplicates = {}, []
    for e in frees:
        if e['return_status'] != '0x0': continue
        last = previous.get(e['pointer'])
        if last:
            start, end = last['return_step'], e['entry_step']
            same_ptr = [a for a in allocation_returns if start < a['step'] < end and a['pointer'] == e['pointer']]
            allocations = [a for a in allocation_entries if start < a['step'] < end]
            if not same_ptr and not allocations:
                duplicates.append(dict(previous_successful_free=last, repeated_successful_free=e,
                    intervening_observed_native_DMC_allocate_calls=0,
                                       intervening_observed_malloc_returns_for_pointer=0 if malloc_complete else None))
        previous[e['pointer']] = e
    for c in cleanup:
        c['native_DMC_frees_in_call_window']=[f for f in frees if c['step']<f['entry_step']<c['return_step']]
    return dict(schema='si34-CM24-native-free-audit/1', result=pin(run/'result.json'),
        trace=pin(run/'trace.jsonl.gz'), raw=pin(raw), tool=pin(__file__),
        causal_entry_return_counter_watches_complete=True,
        malloc_watches_complete=malloc_complete,
        truncated_watch_sites=[dict(pc=hex(pc),hits=w['hits'],records=w['records'])
                               for pc,w in counts.items() if w['hits']!=w['records']],
        native_watch_counts={hex(k):v for k,v in native.items()},
        cleanup_calls=cleanup,
        selected_native_frees=[e for e in frees if 0x11ee0000 <= int(e['pointer'],16) < 0x11ef0000],
        selected_malloc_returns=[e for e in allocation_returns if 0x11ee0000 <= int(e['pointer'],16) < 0x11ef0000],
        repeated_successful_frees_without_observed_allocation=duplicates,
        guest_modified=False, hardware_claim=False,
        limits=['Instruction watches describe CPU registers immediately before execution.',
                'Status0 is separately observed at the native free return instruction.',
                'No allocation means no observed entry to the pinned DMC/malloc APIs; other APIs are not asserted covered.',
                'Repeated successful frees and counter inflation are established; every prior memory write is not traced.'])

def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ('run','raw','output'): p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args();d=inspect(a.run.resolve(strict=True),a.raw.resolve(strict=True))
    a.output.parent.mkdir(parents=True,exist_ok=True)
    with a.output.open('x') as f: json.dump(d,f,indent=2);f.write('\n')
    print(json.dumps(dict(cleanup_calls=len(d['cleanup_calls']),
        repeated_successful_frees=len(d['repeated_successful_frees_without_observed_allocation']))))

if __name__=='__main__': main()
