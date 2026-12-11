#!/usr/bin/env python3
"""Inventory exact CM24 font roots, mutable bytes and conservative cache budgets.

Aligned words and syntactic ARM literal/branch matches are candidate references,
not a proof that every computed/indirect reference is closed. No image is patched.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct

from si34_memory_fontbanks import BASE, FONT_START, FONT_END, font_records, pin, require
from si34_memory_font_render import ENDPOINT_SHA
from verify_si2_runtime_state import Snapshot, observe_pools
from si34_memory_pressure import pool_list
from si34_reset_memory import RAM


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('raw','snapshot','package','output'):
        parser.add_argument('--' + name, type=Path, required=True)
    a = parser.parse_args()
    raw = a.raw.read_bytes(); fonts = font_records(raw)
    package = json.loads((a.package / 'FONT-BANKS.json').read_text())
    require(package['raw']['sha256'] == pin(a.raw)['sha256'], 'package/source binding')
    source = pin(a.snapshot)
    require(source['sha256'] == ENDPOINT_SHA, 'exact accepted Home endpoint')
    snapshot = Snapshot(a.snapshot,dict(nand=4232,arm=204,cpu_events=4))
    live = b''.join(snapshot.physical(BASE+o,65536) for o in range(0,32<<20,65536)); snapshot.finish()
    heads = {f['address']:f for f in fonts}
    def roots(data):
        rows=[]
        for off in range(0,len(data)-3,4):
            address = BASE + off
            if FONT_START <= address < FONT_END: continue
            value = struct.unpack_from('<I',data,off)[0]
            if value in heads:
                kind = ('font-directory' if 0x10b00bcc <= address <= 0x10b00d80 else
                        'default-font-pointer' if address == 0x10c5e86c else
                        'code-literal' if address < 0x10b00000 else 'runtime-or-unclassified')
                rows.append(dict(address=address,value=value,font=heads[value]['name'],kind=kind))
        return rows
    static_roots, live_roots = roots(raw), roots(live)
    initial_addresses={r['address'] for r in static_roots}
    dynamic_roots=[r for r in live_roots if r['address'] not in initial_addresses]
    require(len(static_roots)==96, 'known exact source roots changed')
    # ARMv5 PC-relative LDR word literals can be enumerated without confusing an
    # entire opcode word with a pointer. Even these matches can lie in data.
    literal_refs, incoming = [], {x:[] for x in (0x103dfd78,0x103df0f0,0x103df030)}
    words = struct.unpack('<'+'I'*(len(raw)//4),raw)
    for i, instruction in enumerate(words):
        pc=BASE+4*i
        if FONT_START <= pc < FONT_END: continue
        if instruction & 0x0f7f0000 == 0x051f0000:
            literal=pc+8+((instruction&4095) if instruction&0x800000 else -(instruction&4095))
            if BASE <= literal <= BASE+len(raw)-4 and literal%4==0:
                value=words[(literal-BASE)//4]
                if FONT_START <= value < FONT_END:
                    literal_refs.append(dict(instruction_address=pc,instruction=hex(instruction),
                        literal_address=literal,value=value,
                        exact_font_header=value in heads,syntactic_match_not_full_code_discovery=True))
        if instruction & 0x0e000000 == 0x0a000000:
            delta=(instruction&0xffffff)<<2
            if delta&0x2000000: delta-=0x4000000
            target=pc+8+delta
            if target in incoming:incoming[target].append(dict(address=pc,instruction=hex(instruction)))
    mutations=[]
    for font in fonts:
        off=font['address']-BASE;end=off+font['bytes'];meta=off+font['metadata_bytes']
        changed=[i for i,(x,y) in enumerate(zip(raw[off:meta],live[off:meta])) if x!=y]
        bitmap_changed=sum(x!=y for x,y in zip(raw[meta:end],live[meta:end]))
        mutations.append(dict(font=font['name'],metadata_changed_bytes=len(changed),
            metadata_changed_offsets=changed,bitmap_changed_bytes=bitmap_changed))
    require(all(x['bitmap_changed_bytes']==0 for x in mutations),'live bitmap differs from package source')
    largest_chinese=(fonts[0]['bytes']-fonts[0]['metadata_bytes']+4095)&~4095
    largest_other=max((f['bytes']-f['metadata_bytes']+4095)&~4095 for f in fonts[1:])
    budgets=[]
    for regular_slots in range(1,7):
        cache=largest_chinese+regular_slots*largest_other
        at=(FONT_START+4095)&~4095
        segments=[]
        for name,size in (('metadata',package['retained_metadata_bytes']),
                ('compressed',package['compressed_bitmap_bytes']),('whole-font-caches',cache),
                ('directory',package['candidate_directory_bytes']),('code-and-pool-control-budget',8192)):
            end=(at+size+4095)&~4095
            segments.append(dict(name=name,start=at,bytes=end-at));at=end
        pool_end=FONT_END&~4095;bytes_free=max(0,pool_end-at)
        budgets.append(dict(chinese_slots=1,regular_slots=regular_slots,cache_bytes=cache,
            segments=segments,conditional_pool_start=at,conditional_pool_end=pool_end,
            conditional_pool_extent_bytes=bytes_free,
            conditional_native_free_payload_bytes=max(0,bytes_free-40),
            cache_capacity_does_not_prove_lifetime_closure=True,native_allocator_reclaimed_bytes=0))
    physical=RAM(live);pools=[pool_list(physical,p) for p in observe_pools(physical)['pools']]
    require(all(p['free_list_consistent'] for p in pools),'endpoint pools inconsistent')
    code_ranges=[]
    for name,start,end in (('Unicode resolve',0x103def00,0x103df030),
            ('bank selector',0x103df030,0x103df0f0),('Unicode dispatch',0x103df0f0,0x103df374),
            ('SetFont including default/error paths',0x103dfd78,0x103dff84),
            ('SetPort with tail SetFont',0x103daf14,0x103daffc)):
        code_ranges.append(dict(name=name,start=start,bytes=end-start,
            sha256=hashlib.sha256(raw[start-BASE:end-BASE]).hexdigest()))
    report=dict(schema='si34-font-static-footprint-and-lifetime-inventory/1',
        raw=pin(a.raw),snapshot=source,package=pin(a.package/'FONT-BANKS.json'),tool=pin(__file__),
        aligned_exact_static_header_roots=static_roots,aligned_exact_live_header_roots=live_roots,
        additional_live_header_roots=dynamic_roots,syntactic_ARM_literal_candidates=literal_refs,
        syntactic_incoming_direct_branches={hex(k):v for k,v in incoming.items()},
        immutable_source_routine_pins=code_ranges,endpoint_font_mutations=mutations,
        native_endpoint_pools=pools,child_pools_overlap_and_must_not_be_summed=True,
        cache_budget_matrix=budgets,
        source_footprint=[dict(name='mixed OS code/resources before packed fonts',start=BASE,bytes=FONT_START-BASE),
            dict(name='75 packed built-in fonts',start=FONT_START,bytes=FONT_END-FONT_START),
            dict(name='remaining OS code/data/BSS',start=FONT_END,bytes=BASE+len(raw)-FONT_END)],
        known_obligations=[
            'The 96 static words do not include all live stack/global/port copies; hot relocation is not admitted.',
            'All computed ARM address constructions and indirect consumers remain to be classified.',
            'Unicode dispatcher calls through 0x11493824; SetFont also selects 0x114928c8/0x114948c4 callbacks.',
            'SetFont default/error branches can select external Arial at 0x113c15e8; it must remain supported.',
            'SetFont stores persistent row pointers; neither more cache slots nor one passing UI trace proves their lifetime.',
            'Task, IRQ, callback reentrancy and error exits must enforce/release every borrow before eviction.',
            'No driver code or initial-zero BSS is classified as dead by this inventory.'],
        whole_OS_static_closure=False, font_static_closure=False, runtime_modified=False,
        native_allocator_reclaimed_bytes=0, sources_unchanged=pin(a.snapshot)==source)
    a.output.parent.mkdir(parents=True,exist_ok=True)
    with a.output.open('x') as stream:stream.write(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(static_roots=len(static_roots),additional_live_roots=len(dynamic_roots),
        literal_candidates=len(literal_refs),cache_budgets=[(b['regular_slots'],b['conditional_native_free_payload_bytes'])
            for b in budgets],native_allocator_reclaimed_bytes=0)))


if __name__=='__main__':main()
