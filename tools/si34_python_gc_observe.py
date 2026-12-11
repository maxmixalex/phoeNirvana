#!/usr/bin/env python3
"""Read the native CM24 MicroPython arena in an accepted ordinary endpoint.

The endpoint and NAND are never changed and no guest code is executed. Native
pool capacity and the private GC arena are deliberately reported separately.
"""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import struct
import sys

from si34_memory_fontbanks import BASE, RAW_SHA, pin, require
sys.path.insert(0, str(Path(__file__).resolve().parent/'si34_launcher_handoff'))
from read_stock_vfs import read_ram

CTX = 0x11413c14
CODE = {
    'gc_info': (0x10379234, 0x10379398),
    'gc_init': (0x10379844, 0x103798dc),
    'gc_allocation_failure': (0x10384724, 0x10384760),
    'context_restore': (0x103749b8, 0x103749d8),
    'context_save': (0x10373d88, 0x10373d98),
    'arena_pointer_getter': (0x10373d1c, 0x10373d24),
    'context_destructor': (0x1013a834, 0x1013a85c),
}


def inspect(ram, context=CTX):
    def read(p,n):
        require(n >= 0 and BASE <= p <= BASE+len(ram)-n, 'arena field outside RAM')
        return ram[p-BASE:p-BASE+n]
    def u32(p): return struct.unpack('<I',read(p,4))[0]
    at, at_bytes, final, start, end = struct.unpack('<5I',read(context+0x274,20))
    require(0 < at_bytes <= (32<<20)//64, 'bounded GC allocation table')
    require(at < final <= start < end and final == at+at_bytes, 'GC metadata order')
    require(start % 16 == end % 16 == 0 and end-start == at_bytes*64,
            'native four blocks per table byte and sixteen bytes per block')
    final_bytes = (at_bytes*4+7)//8
    require(final+final_bytes <= start, 'finalizer table overlaps pool')
    states = [(v >> shift)&3 for v in read(at,at_bytes) for shift in (0,2,4,6)]
    counts = Counter(states)
    require(counts[3] == 0, 'endpoint is in a GC mark phase, not an idle arena')
    maximum = run = 0
    heads = []
    for index,state in enumerate(states):
        if state == 0:
            run += 1; maximum = max(maximum,run)
        else: run = 0
        if state == 1: heads.append(index)
        if state == 2:
            require(index > 0 and states[index-1] in (1,2), 'orphan GC tail block')
    allocations=[]
    for index in heads:
        stop=index+1
        while stop<len(states) and states[stop]==2:stop+=1
        allocations.append(dict(address=start+index*16,bytes=(stop-index)*16))
    header = list(struct.unpack('<4I',read(at-16,16)))
    owner=header[3]
    require(header[2] == 0 and at <= end <= header[0], 'backing allocation extent/status')
    descriptor=read(owner,68);dw=struct.unpack('<17I',descriptor)
    require(dw[5] == 0x44594e41, 'backing allocation is not native DYNA memory')
    require(dw[8] <= at-16 < header[0] <= dw[8]+dw[9], 'arena leaves owning native pool')
    require(u32(header[0]+4) == at-16, 'backing allocation successor link')
    require(u32(header[1]) == at-16, 'backing allocation predecessor link')
    requested=struct.unpack('<3I',read(context+0x268,12))
    return dict(context=context,
        backing=dict(pointer=at,payload_extent_bytes=header[0]-at,
            next_block=header[0],previous_block=header[1],status=header[2],
            owner_descriptor=owner,owner_name=descriptor[24:32].split(b'\0')[0].decode(),
            owner_free_counter=dw[11]),
        GC=dict(allocation_table=at,allocation_table_bytes=at_bytes,
            finalizer_table=final,finalizer_table_bytes=final_bytes,
            pool_start=start,pool_end=end,total_bytes=end-start,
            backing_metadata_and_alignment_bytes=header[0]-at-(end-start),
            block_bytes=16,allocation_count=len(allocations),
            used_bytes=(counts[1]+counts[2])*16,free_bytes=counts[0]*16,
            largest_free_bytes=maximum*16,states={str(k):counts[k] for k in range(4)},
            allocations=allocations,allocation_table_sha256=hashlib.sha256(read(at,at_bytes)).hexdigest(),
            lock_depth=struct.unpack('<H',read(context+0x38c,2))[0],
            auto_collect=struct.unpack('<H',read(context+0x38e,2))[0]),
        native_requested_byte_counters=dict(total=requested[0],current=requested[1],peak=requested[2],
            offsets=[0x268,0x26c,0x270],
            not_a_sampled_GC_live_high_water=True,
            explanation='Native malloc wrappers update requested-byte counters; implicit GC collection is not established to subtract them. GC live high-water is not inferred.'),
        native_default_pool=u32(0x11330390),
        native_heap_free_is_not_GC_free=True)


def inspect_contexts(ram, contexts):
    """Account explicit live/saved context observations without counting aliases twice.

    Callers must establish which owners are live; an intact saved context or an
    allocation header alone does not prove current document ownership. The live
    global often aliases a saved context and is consequently not another arena.
    """
    require(contexts and len(set(contexts)) == len(contexts),
            'explicit unique context addresses required')
    observations = [inspect(ram, context) for context in contexts]
    arenas = {}
    owners = {}
    for observed in observations:
        backing, gc = observed['backing'], observed['GC']
        pointer = backing['pointer']
        if pointer in arenas:
            previous = arenas[pointer]
            require(previous['backing'] == backing and previous['GC'] == gc,
                    'aliased contexts disagree about arena boundaries or GC state')
            previous['contexts'].append(observed['context'])
            continue
        lo, hi = pointer-16, backing['next_block']
        require(all(hi <= item['backing']['pointer']-16 or
                    item['backing']['next_block'] <= lo for item in arenas.values()),
                'distinct context backing allocations overlap')
        arenas[pointer] = dict(contexts=[observed['context']], backing=backing, GC=gc)
        owner = backing['owner_descriptor']
        state = dict(descriptor=owner, name=backing['owner_name'],
                     native_free_bytes=backing['owner_free_counter'])
        require(owner not in owners or owners[owner] == state,
                'contexts disagree about their native owner')
        owners[owner] = state
    unique = list(arenas.values())
    return dict(context_observations=observations, unique_arenas=unique,
        observed_contexts=len(observations), unique_arena_count=len(unique),
        aliases_not_counted_as_additional_arenas=len(observations)-len(unique),
        total_backing_bytes=sum(a['backing']['payload_extent_bytes'] for a in unique),
        total_GC_capacity_bytes=sum(a['GC']['total_bytes'] for a in unique),
        total_GC_used_bytes=sum(a['GC']['used_bytes'] for a in unique),
        total_GC_free_bytes=sum(a['GC']['free_bytes'] for a in unique),
        largest_request_in_any_one_arena_bytes=max(a['GC']['largest_free_bytes'] for a in unique),
        native_owners=list(owners.values()),
        context_ownership_must_be_established_by_caller=True,
        GC_capacity_cannot_be_combined_across_contexts=True,
        native_free_is_not_GC_capacity=True, endpoint_only=True)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('raw','run','pools','output'):p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args();raw=a.raw.read_bytes()
    require(hashlib.sha256(raw).hexdigest()==RAW_SHA,'exact CM24 input identity')
    run=json.loads(a.run.read_text());pools=json.loads(a.pools.read_text())
    require(run['clean_model_segment'] and run['model_segment_accepted'] and
            run['returncode']==0 and pools['passed'],'accepted endpoint and native pools')
    snapshot=Path(run['paired_state']['snapshot']['path'])
    require(pin(snapshot)==run['paired_state']['snapshot'],'snapshot pairing identity')
    inputs=[pin(p)for p in (a.raw,a.run,a.pools,snapshot)]
    ram,layout=read_ram(snapshot,run['summary'])
    verified={}
    for name,(lo,hi)in CODE.items():
        expected=raw[lo-BASE:hi-BASE];actual=ram[lo-BASE:hi-BASE]
        require(actual==expected,'native Python code differs: '+name)
        verified[name]=dict(start=lo,end=hi,sha256=hashlib.sha256(actual).hexdigest())
    result=inspect(ram)
    native=[]
    for pool in pools['pools']:
        native.append(dict(name=pool['descriptor']['name'],
            free_bytes=pool['validated_total_free_payload'],
            largest_free_bytes=pool['validated_largest_free_payload']))
    require(inputs==[pin(p['path'])for p in inputs],'source changed during observation')
    report=dict(schema='si34-native-python-GC-endpoint/1',passed=True,inputs=inputs,
        reader=pin(__file__),helper=pin(Path(__file__).resolve().parent/'si34_launcher_handoff/read_stock_vfs.py'),
        snapshot_layout=layout,native_code_verified=verified,**result,
        native_pools=native,native_pool_count=len(native),endpoint_only=True,
        new_guest_execution=False,new_native_allocation=False,original_NAND_modified=False,
        GC_live_high_water_available=False,whole_system_qualified=False)
    with a.output.open('x')as f:f.write(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(report=pin(a.output),backing=result['backing'],
        GC={k:v for k,v in result['GC'].items()if k!='allocations'},
        requested_byte_counters=result['native_requested_byte_counters'])))


if __name__=='__main__':main()
