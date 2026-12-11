#!/usr/bin/env python3
"""Check whether a previously live GC backing extent is on a later native free chain.

This only reports endpoint coverage by validated free intervals. It does not
interpret stale context pointers or last-allocation counters as live ownership.
"""
import argparse
import json
from pathlib import Path
from si34_memory_fontbanks import pin, require


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--before-GC',dest='before_gc',type=Path,required=True)
    p.add_argument('--after-pools',type=Path,required=True)
    p.add_argument('--output',type=Path,required=True)
    a=p.parse_args();before=json.loads(a.before_gc.read_text());after=json.loads(a.after_pools.read_text())
    require(before['schema']=='si34-native-python-GC-endpoint/1' and before['passed'],
        'validated live GC backing observation required')
    require(after['passed'] and after['original_model_segment_accepted'],'validated later native free chains required')
    def checked(item):
        require(pin(item['path'])==item,'observation/parent metadata binding')
        return json.loads(Path(item['path']).read_text())
    previous_pools=checked(before['inputs'][2])
    require(previous_pools['inputs'][0]==before['inputs'][1] and
        previous_pools['inputs'][1]==after['inputs'][1],'same ordinary result and exact candidate build')
    previous_result=before['inputs'][1];at=after['inputs'][0];ancestry=[]
    for _ in range(64):
        if at==previous_result:break
        result=checked(at)
        require(result['model_segment_accepted'] and not result['guest_registers_or_PC_changed'],
            'accepted ordinary descendant without guest injection')
        plan=checked(result['plan'])
        require(plan['build']==after['inputs'][1],'candidate changed between observations')
        ancestry.append(at);at=plan['source_result']
    else:raise ValueError('previous live GC endpoint not found in bounded parent chain')
    require(ancestry and at==previous_result,'release observation must follow the live GC endpoint')
    owner=before['backing']['owner_descriptor'];start=before['backing']['pointer']
    end=start+before['backing']['payload_extent_bytes']
    pool=next(x for x in after['pools']if int(x['descriptor']['address'],16)==owner)
    require(pool['free_list_consistent'],'owner free-chain validation')
    coverage=[]
    for node in pool['nodes']:
        if node['status']!=1:continue
        lo=max(start,node['address']+16);hi=min(end,node['end'])
        if lo<hi:coverage.append(dict(begin=lo,end=hi,bytes=hi-lo,free_node=node['address']))
    coverage.sort(key=lambda x:x['begin'])
    cursor=start
    for row in coverage:
        require(row['begin']>=cursor,'overlapping free intervals')
        cursor=row['end']
    covered=sum(x['bytes']for x in coverage);complete=covered==end-start
    report=dict(schema='si34-native-python-arena-release-observation/1',
        before_GC=pin(a.before_gc),after_native_pools=pin(a.after_pools),tool=pin(__file__),
        same_candidate_accepted_ordinary_descendants=ancestry,
        previous_live_backing=dict(start=start,end=end,bytes=end-start,owner=owner),
        validated_free_chain_coverage=coverage,bytes_now_on_owner_free_chain=covered,
        whole_previous_arena_payload_now_native_free=complete,
        release_endpoint_proven=complete,
        partial_coverage_may_include_intervening_reuse_and_is_not_a_leak_diagnosis=not complete,
        stale_global_context_or_last_pointer_not_used_as_ownership=True,
        new_guest_execution=False,guest_RAM_modified=False,whole_system_qualified=False)
    with a.output.open('x')as f:f.write(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(report=pin(a.output),released_extent_bytes=covered,whole_arena_free=complete)))


if __name__=='__main__':main()
