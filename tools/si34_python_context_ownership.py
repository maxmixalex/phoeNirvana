#!/usr/bin/env python3
"""Bind live/saved Python arenas to allocated native document-owner fields.

Read-only endpoint evidence. An occurrence search is only a candidate locator;
native allocation headers, both owner fields and original accessors are checked.
No guest instruction is run and no guest memory or saved input is modified.
"""
import argparse
import json
from pathlib import Path
import re
import struct

from build_si34_python_arena import load_module, contract, verify_python_arena, observation_image
from si34_memory_fontbanks import BASE, RAW_SHA, pin, require
from si34_python_gc_observe import inspect, inspect_contexts, CTX, read_ram

CODE = {'owner_getters_setters': (0x1005825c, 0x100582e4),
        'owner_context_release': (0x10058670, 0x100586a0),
        'context_destructor': (0x1013a834, 0x1013a85c),
        'context_save': (0x10373d88, 0x10373d98),
        'context_restore': (0x103749b8, 0x103749d8)}


def observe(ram):
    def read(p, n):
        require(BASE <= p <= BASE+len(ram)-n, 'bounded RAM read')
        return ram[p-BASE:p-BASE+n]
    def word(p): return struct.unpack('<I', read(p, 4))[0]
    def refs(value):
        return [BASE+m.start() for m in re.finditer(re.escape(struct.pack('<I', value)), ram)
                if not m.start()%4]
    def allocation(pointer, minimum):
        owner = word(pointer-4)
        fixed = struct.unpack('<17I', read(owner, 68))
        if fixed[3] == 0x50415254:
            base, size, payload, available, allocated, head = fixed[6:12]
            stride = payload+8
            require(payload >= minimum and base+8 <= pointer <= base+size-payload and
                    (pointer-base-8)%stride == 0 and available+allocated == size//stride,
                    'native fixed-partition geometry and counts')
            free = set()
            for _ in range(available):
                require(head not in free and base <= head <= base+size-stride and
                        (head-base)%stride == 0 and word(head+4) == owner,
                        'bounded native fixed free chain')
                free.add(head);head=word(head)
            require(head == 0 and pointer-8 not in free and word(pointer-8) == 0,
                    'fixed owner object must be allocated, not on its free chain')
            return dict(pointer=pointer,payload_bytes=payload,end=pointer+payload,
                        owner_descriptor=owner,owner_name=read(owner+16,8).split(b'\0')[0].decode(),
                        allocation_kind='PART',validated_free_partitions=available,status=0)
        end, previous, status, owner = struct.unpack('<4I', read(pointer-16, 16))
        require(status == 0 and pointer+minimum <= end <= BASE+len(ram),
                'currently allocated native extent')
        dw = struct.unpack('<17I', read(owner, 68))
        require(dw[5] == 0x44594e41 and dw[8] <= pointer-16 < end <= dw[8]+dw[9],
                'native DYNA owner and pool bounds')
        require(word(previous) == pointer-16 and word(end+4) == pointer-16,
                'native reciprocal adjacent allocation headers')
        return dict(pointer=pointer, payload_bytes=end-pointer, end=end, owner_descriptor=owner,
                    allocation_kind='DYNA',
                    owner_name=read(owner+24, 8).split(b'\0')[0].decode(), status=status)
    live = inspect(ram)
    saved = []
    for location in refs(live['backing']['pointer']):
        context = location-0x274
        if context == CTX:
            continue
        try:
            header = allocation(context, 0x3a0)
            candidate = inspect(ram, context)
            require(candidate['backing'] == live['backing'] and candidate['GC'] == live['GC'],
                    'live alias must have identical GC state')
        except (ValueError, UnicodeDecodeError):
            continue
        saved.append((context, header))
    require(saved, 'no allocated saved context aliases the live global')
    owners = {}
    for context, header in saved:
        for location in refs(context):
            for offset in (0x144, 0x148):
                owner = location-offset
                try:
                    owner_header = allocation(owner, 0x14c)
                    contexts = [word(owner+o) for o in (0x144, 0x148)]
                    require(len(set(contexts)) == 2 and all(contexts), 'two distinct saved contexts')
                    context_headers = [allocation(p, 0x3a0) for p in contexts]
                    budget = inspect_contexts(ram, [CTX]+contexts)
                    require(budget['unique_arena_count'] == 2 and
                            budget['aliases_not_counted_as_additional_arenas'] == 1,
                            'owner fields must resolve two arenas with one live alias')
                except (ValueError, UnicodeDecodeError):
                    continue
                parent_candidates = []
                for at in refs(owner):
                    parent = at-0xe0
                    try: parent_header = allocation(parent, 0xe4)
                    except (ValueError, UnicodeDecodeError): continue
                    parent_candidates.append(dict(parent=parent, owner_field_offset=0xe0,
                                                  allocation=parent_header))
                owners[owner] = dict(owner=owner, allocation=owner_header,
                    fields=[dict(offset=o, context=c, allocation=h, aliases_live_global=c==context)
                            for o,c,h in zip((0x144,0x148), contexts, context_headers)],
                    allocated_parent_candidates=parent_candidates, budget=budget)
    require(len(owners) == 1, 'unique allocated two-context native owner required')
    return dict(live_global=CTX, owner=next(iter(owners.values())),
        occurrence_search_not_liveness_proof=True, native_headers_and_owner_fields_verified=True,
        UI_Editor_Shell_labels_not_inferred_from_offsets=True,
        full_document_registry_reachability_not_claimed=True)


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    for name in ('run','pools','raw','module','output'): ap.add_argument('--'+name,type=Path,required=True)
    a=ap.parse_args()
    def bound(record):
        require(pin(record['path'])==record,'bound input changed')
        return json.loads(Path(record['path']).read_text())
    run=json.loads(a.run.read_text());pools=json.loads(a.pools.read_text())
    require(run['model_segment_accepted'] and run['clean_model_segment'] and run['returncode']==0,
            'accepted ordinary endpoint')
    require(pools['passed'] and pools['inputs'][0]==pin(a.run),'matching native pool observation')
    plan=bound(run['plan']);build=bound(plan['build']);runtime=bound(build['runtime'])
    require(len([m for m in runtime['native_modules']if m.get('manifest')==pin(a.module)])==1,
            'installed module belongs to this candidate build')
    module=load_module(a.module);blob=contract(module);raw=a.raw.read_bytes()
    require(pin(a.raw)['sha256']==RAW_SHA,'exact source raw')
    snapshot=Path(run['paired_state']['snapshot']['path'])
    require(pin(snapshot)==run['paired_state']['snapshot'],'paired snapshot')
    inputs=[pin(p)for p in (a.run,a.pools,a.raw,a.module,snapshot)]
    ram,layout=read_ram(snapshot,run['summary'])
    checked=observation_image(ram,module);at=module['symbols']['pnpy_stats'];n=4*len(module['stats_fields'])
    values=struct.unpack_from('<'+str(n//4)+'I',ram,at-BASE)
    stats=dict(zip(module['stats_fields'],values))
    verify_python_arena(checked,module)
    code={}
    for name,(lo,hi)in CODE.items():
        require(ram[lo-BASE:hi-BASE]==raw[lo-BASE:hi-BASE],'original ownership code changed')
        code[name]=dict(begin=lo,end=hi)
    observation=observe(ram)
    live=inspect(ram);last=stats['last_pointer']
    require(inputs==[pin(x['path'])for x in inputs],'read-only observation changed an input')
    report=dict(schema='si34-python-context-ownership/1',passed=True,inputs=inputs,tool=pin(__file__),
        original_code_verified=code,snapshot_layout=layout,installed_module_stats=stats,
        last_allocator_pointer=last,live_arena_pointer=live['backing']['pointer'],
        last_allocator_pointer_is_live=last==live['backing']['pointer'],**observation,
        guest_execution=False,guest_memory_modified=False,source_snapshot_unchanged=True,
        allocator_failure_repaired=False,whole_system_qualified=False)
    with a.output.open('x')as f:json.dump(report,f,indent=2);f.write('\n')
    print(json.dumps(dict(output=pin(a.output),owner=observation['owner']['owner'],
        contexts=observation['owner']['fields'],last_pointer_is_live=last==live['backing']['pointer'])))


if __name__=='__main__':main()
