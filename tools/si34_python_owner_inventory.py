#!/usr/bin/env python3
"""Inventory allocated native Python owners, including inactive problems.

This reads accepted snapshots only. Object headers and owner fields establish
allocated ownership candidates; UI switching must separately establish problem
identity. No full document-registry reachability or multiple-owner success is
inferred from an occurrence search or an expected owner count.
"""
import argparse
import json
from pathlib import Path
import re
import struct

from build_si34_python_arena import load_module, contract, verify_python_arena, observation_image
from si34_memory_fontbanks import BASE, RAW_SHA, pin, require
from si34_python_gc_observe import inspect, CTX, read_ram
from si34_python_context_ownership import CODE
from si3_memory_layout import FIXED_TABLE


def inventory(ram, pools):
    def read(a,n):
        require(n >= 0 and BASE <= a <= BASE+len(ram)-n, 'bounded RAM read')
        return ram[a-BASE:a-BASE+n]
    def word(a): return struct.unpack('<I',read(a,4))[0]
    def refs(v):
        return [BASE+x.start() for x in re.finditer(re.escape(struct.pack('<I',v)),ram)
                if not x.start()%4]
    fixed={};fixed_checks=[]
    for i,pool in enumerate(pools['fixed_pools']):
        owner=FIXED_TABLE+i*0x58 if i<5 else 0x1148263c
        w=struct.unpack('<17I',read(owner,68));start,size,payload,available,allocated,head=w[6:12]
        require(w[3]==0x50415254 and (start,size,payload,available,allocated)==
                (int(pool['start'],16),pool['bytes'],pool['partition_bytes'],
                 pool['available_partitions'],pool['allocated_partitions']), 'fixed descriptor identity')
        stride=payload+8;count=size//stride
        require(available+allocated==count,'fixed count consistency')
        free=set()
        for _ in range(available):
            require(head not in free and start<=head<=start+size-stride and
                    (head-start)%stride==0 and word(head+4)==owner,'bounded fixed free chain')
            free.add(head);head=word(head)
        require(head==0,'fixed free chain termination')
        actual=0
        for index in range(count):
            at=start+index*stride
            require(word(at+4)==owner,'fixed partition owner')
            if at in free:continue
            require(word(at)==0,'allocated fixed partition header')
            fixed[at+8]=dict(pointer=at+8,payload_bytes=payload,end=at+8+payload,
                owner_descriptor=owner,owner_name=pool['name'],allocation_kind='PART',status=0)
            actual+=1
        require(actual==allocated,'fixed allocated partition count')
        fixed_checks.append(dict(name=pool['name'],allocated=actual,free=available,
                                 free_chain_verified=True))
    dynamic={int(p['descriptor']['address'],16):p['descriptor'] for p in pools['pools']}

    def allocation(pointer,minimum):
        if pointer in fixed:
            h=fixed[pointer];require(h['payload_bytes']>=minimum,'fixed allocation too small');return h
        end,previous,status,owner=struct.unpack('<4I',read(pointer-16,16))
        require(owner in dynamic and status==0 and pointer+minimum<=end,
                'allocated DYNA extent and registered owner')
        d=dynamic[owner];start=int(d['start'],16);w=struct.unpack('<17I',read(owner,68))
        require(w[5]==0x44594e41 and start<=pointer-16<end<start+d['bytes'],
                'registered DYNA allocation bounds')
        require(start<=previous<start+d['bytes'] and word(previous)==pointer-16 and
                word(end+4)==pointer-16,'reciprocal DYNA allocation headers')
        return dict(pointer=pointer,payload_bytes=end-pointer,end=end,owner_descriptor=owner,
                    owner_name=d['name'],allocation_kind='DYNA',status=0)

    try:live=inspect(ram);live_error=None
    except (ValueError,UnicodeDecodeError) as e:live=None;live_error=str(e)
    owners=[];arena_owner={};incomplete=[]
    for pointer,header in sorted(fixed.items()):
        if header['payload_bytes']<0x14c:continue
        contexts=[word(pointer+o)for o in (0x144,0x148)]
        if not any(contexts):continue
        found=[]
        for offset,context in zip((0x144,0x148),contexts):
            try:
                h=allocation(context,0x3a0);gc=inspect(ram,context)
                require(gc['backing']['owner_name']=='PSMEM','Python backing must belong to PSMEM')
                b=allocation(gc['backing']['pointer'],gc['backing']['payload_extent_bytes'])
                require(b['payload_bytes']==gc['backing']['payload_extent_bytes'],'GC backing extent')
                aliases=live is not None and gc['backing']['pointer']==live['backing']['pointer']
                if aliases:require(gc['GC']==live['GC'],'live GC and saved alias disagree')
                found.append(dict(offset=offset,context=context,allocation=h,backing=b,
                    GC={k:gc['GC'][k]for k in ('total_bytes','used_bytes','free_bytes',
                        'largest_free_bytes','allocation_table_sha256')},aliases_live_global=aliases))
            except (ValueError,UnicodeDecodeError):continue
        if not found:continue
        if len(found)!=2 or len(set(contexts))!=2:
            incomplete.append(dict(owner=pointer,fields=contexts,valid_contexts=found));continue
        require(len({x['backing']['pointer']for x in found})==2,'owner fields alias one arena')
        parents=[]
        for at in refs(pointer):
            try:h=allocation(at-0xe0,0xe4)
            except (ValueError,UnicodeDecodeError):continue
            parents.append(dict(parent=at-0xe0,field_offset=0xe0,allocation=h))
        for x in found:
            require(x['backing']['pointer']not in arena_owner,'distinct owners share an arena')
            arena_owner[x['backing']['pointer']]=pointer
        owners.append(dict(owner=pointer,allocation=header,contexts=found,
                           allocated_parent_candidates=parents))
    live_owners=[o['owner']for o in owners if any(c['aliases_live_global']for c in o['contexts'])]
    require(len(live_owners)<=1,'multiple owners alias live global')
    valid=not incomplete and ((not owners and live is None)or(len(live_owners)==1))
    return dict(inventory_valid=valid,owners=owners,complete_owner_count=len(owners),
        independent_arena_count=len(arena_owner),live_global=CTX,live_owner=live_owners[0]if live_owners else None,
        live_global_valid=live is not None,live_global_decode_error=live_error,
        incomplete_owner_candidates=incomplete,fixed_pool_checks=fixed_checks,
        total_backing_bytes=sum(c['backing']['payload_bytes']for o in owners for c in o['contexts']),
        full_document_registry_reachability_claimed=False,
        UI_problem_identity_requires_independent_frames=True,
        simultaneous_list_contents_not_inferred_from_GC_size=True)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('run','pools','raw','module','output'):p.add_argument('--'+name,type=Path,required=True)
    p.add_argument('--expected-owners',type=int)
    a=p.parse_args();require(a.expected_owners is None or 0<=a.expected_owners<=8,'bounded expectation')
    run=json.loads(a.run.read_text());pools=json.loads(a.pools.read_text())
    require(run['model_segment_accepted'] and run['clean_model_segment'] and run['returncode']==0,
            'accepted ordinary endpoint')
    require(pools['passed'] and pools['inputs'][0]==pin(a.run),'matching validated pools')
    def bound(record):
        require(pin(record['path'])==record,'bound metadata changed')
        return json.loads(Path(record['path']).read_text())
    plan=bound(run['plan']);build=bound(plan['build']);runtime=bound(build['runtime'])
    require(len([x for x in runtime['native_modules']if x.get('manifest')==pin(a.module)])==1,
            'same installed Python module')
    module=load_module(a.module);blob=contract(module);raw=a.raw.read_bytes()
    require(pin(a.raw)['sha256']==RAW_SHA,'exact CM24 original')
    snp=Path(run['paired_state']['snapshot']['path']);require(pin(snp)==run['paired_state']['snapshot'],
                                                           'paired snapshot changed')
    inputs=[pin(x)for x in (a.run,a.pools,a.raw,a.module,snp)]
    ram,layout=read_ram(snp,run['summary']);checked=observation_image(ram,module)
    at=module['symbols']['pnpy_stats'];n=4*len(module['stats_fields'])
    stats=dict(zip(module['stats_fields'],struct.unpack_from('<'+str(n//4)+'I',ram,at-BASE)))
    verify_python_arena(checked,module)
    for lo,hi in CODE.values():require(ram[lo-BASE:hi-BASE]==raw[lo-BASE:hi-BASE],
                                      'original ownership code changed')
    result=inventory(ram,pools);expected=a.expected_owners is None or result['complete_owner_count']==a.expected_owners
    report=dict(schema='si34-python-allocated-owner-inventory/1',passed=result['inventory_valid']and expected,
        inputs=inputs,tool=pin(__file__),build=plan['build'],snapshot_layout=layout,
        expected_owners=a.expected_owners,expected_owner_count_matched=expected,
        original_code_verified={k:dict(begin=v[0],end=v[1])for k,v in CODE.items()},
        module_stats=stats,**result,guest_execution=False,guest_memory_modified=False,
        independent_problem_UI_qualified=False,whole_system_qualified=False)
    require(inputs==[pin(x['path'])for x in inputs],'read-only input changed')
    with a.output.open('x')as f:json.dump(report,f,indent=2);f.write('\n')
    print(json.dumps(dict(report=pin(a.output),passed=report['passed'],owners=result['complete_owner_count'],
                         arenas=result['independent_arena_count'],live_owner=result['live_owner'])))
    if not report['passed']:raise SystemExit(2)


if __name__=='__main__':main()
