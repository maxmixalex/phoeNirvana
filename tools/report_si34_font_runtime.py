#!/usr/bin/env python3
"""Read native cache counters and allocator lists from a paired ordinary run."""
import argparse
import json
from pathlib import Path
import struct

from build_si34_font_cache import module_bytes,verify_font_cache
from si34_memory_fontbanks import BASE,pin,require
from verify_si2_runtime_state import Snapshot,observe_pools
from si34_memory_pressure import pool_list


def checked(spec):
    require(pin(spec['path'])==spec,'file binding differs: '+spec['path'])
    return Path(spec['path'])


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('result','candidate','output'):p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();result=json.loads(a.result.read_text());candidate=json.loads(a.candidate.read_text())
    require(result['model_segment_accepted'] and result['source_inputs_unchanged'] and
            result['guest_registers_or_PC_changed'] is False,'ordinary clean paired result required')
    plan=json.loads(checked(result['plan']).read_text())
    require(plan['build']==candidate['launcher_build'],'run and candidate Launcher differ')
    checked(plan['build']);require(plan['inputs']['payload']==candidate['payload'],'paired payload differs')
    module_path=checked(candidate['features']['font_cache']);module=json.loads(module_path.read_text())
    image=checked(candidate['runtime_image']).read_bytes();verify_font_cache(image,module)
    checked(candidate['runtime']);checked(candidate['launcher']);checked(candidate['payload'])
    snapshot=checked(result['paired_state']['snapshot']);checked(result['paired_state']['NAND'])
    s=Snapshot(snapshot,dict(nand=4232,arm=204,cpu_events=4));symbols=module['symbols']
    blob=module_bytes(module);immutable_end=symbols['pnfc_stats']
    require(s.physical(module['module_start'],immutable_end-module['module_start'])==
            blob[:immutable_end-module['module_start']],'live module immutable bytes differ')
    for h in module['hooks']:
        require(struct.unpack('<I',s.physical(h['address'],4))[0]==h['after'],'live font hook differs')
    counters=list(struct.unpack('<16I',s.physical(symbols['pnfc_stats'],64)))
    names=['magic','prepares','hits','replacements','allocation_failures','fallbacks','unknown_fonts',
        'original_restores','copied_bitmap_bytes','renderer_entries','peak_active_borrows',
        'pin_faults','current_font','reserved13','reserved14','reserved15']
    stats=dict(zip(names,counters));slots=[]
    for i in range(3):
        words=struct.unpack('<7I',s.physical(symbols['pnfc_slots']+28*i,28))
        slots.append(dict(zip(('data','capacity','font','borrows','current','valid','reserved'),words)))
    pools=[pool_list(s,x) for x in observe_pools(s)['pools']];s.finish()
    require(stats['magic']==0x31434650 and stats['prepares']>0 and stats['renderer_entries']>0 and
            stats['pin_faults']==0,'cache did not execute cleanly')
    require(all(x['free_list_consistent'] for x in pools),'native allocator lists inconsistent')
    require(all(x['reserved']==0 and x['borrows']==0 for x in slots),
            'endpoint is inside an active cache borrow or allocation; sample is not a quiescent cache endpoint')
    output=dict(schema='si34-native-font-cache-ordinary-observation/1',
        candidate=pin(a.candidate),source_commit=candidate['source_commit'],source_result=pin(a.result),
        module=pin(module_path),runtime_image=candidate['runtime_image'],launcher=candidate['launcher'],
        payload=candidate['payload'],model=plan['inputs']['model'],paired_state=result['paired_state'],
        immutable_module_and_hooks_exact=True,stats=stats,slots=slots,pools=pools,
        cache_heap_payload_bytes=sum(x['capacity'] for x in slots if x['data']),
        all_native_free_lists_consistent=True,original_font_backing_retained=True,
        native_allocator_reclaimed_bytes=0,full_application_matrix_passed=False,
        native_return_complete=False,physical_hardware=False)
    a.output.parent.mkdir(parents=True,exist_ok=True)
    require(not a.output.exists(),'output must be new')
    a.output.write_text(json.dumps(output,indent=2)+'\n')
    print(json.dumps(dict(output=str(a.output),stats=stats,
        pools=[dict(name=x['descriptor']['name'],total=x['descriptor']['bytes'],
            free=x['validated_total_free_payload'],largest=x['validated_largest_free_payload'])for x in pools])))


if __name__=='__main__':main()
