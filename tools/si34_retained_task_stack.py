#!/usr/bin/env python3
"""Read-only ownership of the observed r6 PNV0005 allocation after USB export.

No instructions execute and no snapshot, heap, task or register is changed.
Endpoint ownership does not establish whether the task ought to be destroyed.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import sys

from si34_memory_fontbanks import BASE, RAW_SHA, pin, require
sys.path.insert(0, str(Path(__file__).resolve().parent/'si34_launcher_handoff'))
from read_stock_vfs import read_ram

HEAD, COUNT = 0x1149a05c, 0x1149a064
CODE = {
    'native_task_creation': (0x1042a990, 0x1042ab68),
    'native_task_count': (0x1042ab80, 0x1042ab98),
    'native_task_enumeration': (0x1042ade4, 0x1042ae44),
    'native_task_entry_wrapper': (0x1042a238, 0x1042a28c),
    'native_pipe_suspend': (0x103a4780, 0x103a4800),
    'native_pipe_suspend_cleanup': (0x103a4058, 0x103a4094),
}


def inspect(ram, pointer, expected_registered):
    def read(a, n):
        require(BASE <= a <= BASE+len(ram)-n, 'bounded RAM read')
        return ram[a-BASE:a-BASE+n]
    def word(a): return struct.unpack('<I', read(a, 4))[0]
    def refs(value):
        return [BASE+x.start() for x in re.finditer(re.escape(struct.pack('<I', value)), ram)
                if not x.start()%4]
    def name(a): return read(a, 8).split(b'\0')[0].decode('ascii')

    header = dict(zip(('end','previous','status','owner'),
                      struct.unpack('<4I', read(pointer-16, 16))))
    require(header['owner'] == 0x10df6154, 'observed PNV0005 native owner')
    require(word(header['previous']) == pointer-16 and word(header['end']+4) == pointer-16,
            'native allocation predecessor and successor links')
    occurrences = refs(pointer)
    head, count, current = word(HEAD), word(COUNT), word(HEAD)
    require(0 < count <= 128, 'bounded native registered task count')
    tasks = []
    for _ in range(count):
        require(current not in [t['address'] for t in tasks] and word(current+12) == 0x5441534b,
                'unique TASK-magic registry entry')
        require(word(word(current)+4) == current and word(word(current+4)) == current,
                'reciprocal native task registry links')
        tasks.append(dict(address=current, name=name(current+16),
                          state=read(current+24,1)[0], stack_base=word(current+0x24)))
        current=word(current+4)  # Same direction as original native enumerator.
    require(current == head, 'registry ring and native count disagree')
    owners = [t for t in tasks if t['stack_base'] == pointer]
    require(len(owners) == int(expected_registered), 'registered owner count differs')
    result=dict(allocation_header_address=pointer-16, payload_pointer=pointer,
                allocation=header, exact_pointer_occurrences=occurrences,
                occurrences_alone_are_not_liveness_proof=True,
                registry_head_global=HEAD, registry_count_global=COUNT,
                registry_head=head, registered_task_count=count, tasks=tasks)
    if not expected_registered:
        require(header['status'] == 1, 'before-export block must still be free')
        result['registered_stack_owner']=None
        return result

    t=owners[0];a=t['address'];size=word(a+0x30);high=word(a+0x28);sp=word(a+0x2c)
    require(header['status'] == 0 and header['end']-pointer == size == 65536 and
            pointer <= sp < sp+48 <= high == header['end']-8, 'allocated native task stack extent')
    require(a+0x24 in occurrences, 'registered task stack field must reference allocation')
    context=list(struct.unpack('<12I',read(sp,48)))
    require(context[0] == 0 and context[1]&31 in (0x13,0x1f) and context[11] == 0x103a47cc,
            'saved native context returns immediately after original pipe suspension')
    wait=word(a+0x6c);pipe=word(wait+12)
    require(t['state'] == 5 and word(a+0x68) == 0x103a4058,
            'original pipe suspend state and cleanup')
    require(pointer <= wait < wait+36 <= high and word(wait) == wait and word(wait+4) == wait,
            'single bounded suspension record in allocated stack')
    require(word(wait+16) == a and word(pipe+12) == 0x50495045 and
            word(pipe+0x3c) == 1 and word(pipe+0x44) == wait,
            'PIPE-magic object and task waiter mutually reference each other')
    require(t['name'] == 'TSK002F' and name(pipe+16) == 'UDP_CN_N',
            'this evidence observer is bounded to the observed native task and pipe')
    result['registered_stack_owner']=dict(**t, stack_high=high, saved_sp=sp,
        stack_bytes=size, declared_entry=word(a+0x5c),
        TCB_observed_prefix_bytes=0x70, full_TCB_size_not_inferred=True,
        saved_context_words=context, saved_return_pc=context[11],
        suspend_record=wait, cleanup=word(a+0x68), pipe=pipe,
        pipe_name=name(pipe+16), pipe_waiters=word(pipe+0x3c),
        exact_TCB_pointer_occurrences=refs(a),
        payload_sha256=hashlib.sha256(read(pointer,size)).hexdigest())
    return result


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for n in ('before','after','closed','raw','output'):
        parser.add_argument('--'+n,type=Path,required=True)
    a=parser.parse_args();require(pin(a.raw)['sha256'] == RAW_SHA,'exact CM24 raw')
    raw=a.raw.read_bytes();rows=[];builds=[];pointer=None
    for label,path in [('before',a.before),('after',a.after),('closed',a.closed)]:
        run=json.loads(path.read_text());require(run['model_segment_accepted'] and
            run['clean_model_segment'] and run['returncode'] == 0, 'accepted ordinary endpoint')
        plan_path=Path(run['plan']['path']);require(pin(plan_path)==run['plan'],'plan changed')
        plan=json.loads(plan_path.read_text());builds.append(plan['build'])
        pools_path=path.parent.parent/'POOLS.json';pools=json.loads(pools_path.read_text())
        require(pools['passed'] and pools['inputs'][0] == pin(path),'bound native pool observation')
        pool=next(p for p in pools['pools'] if p['descriptor']['name']=='PNV0005')
        if pointer is None:pointer=next(n for n in pool['nodes']if n['status']==1)['address']+16
        snapshot=Path(run['paired_state']['snapshot']['path'])
        require(pin(snapshot)==run['paired_state']['snapshot'],'snapshot changed')
        ram,layout=read_ram(snapshot,run['summary']);checked={}
        for name,(lo,hi) in CODE.items():
            require(ram[lo-BASE:hi-BASE]==raw[lo-BASE:hi-BASE], 'original native code changed: '+name)
            checked[name]=dict(begin=lo,end=hi,sha256=hashlib.sha256(raw[lo-BASE:hi-BASE]).hexdigest())
        require(struct.unpack_from('<I',raw,0x1042ae40-BASE)[0]==HEAD and
                struct.unpack_from('<I',raw,0x1042ab94-BASE)[0]==COUNT,
                'native task enumerator/count literal identities')
        rows.append(dict(label=label,run=pin(path),snapshot=pin(snapshot),pools=pin(pools_path),
            PNV0005_available=pool['validated_total_free_payload'],
            original_code_verified=checked,observation=inspect(ram,pointer,label!='before')))
        require(pin(snapshot)==run['paired_state']['snapshot'],'snapshot changed during observation')
    require(all(b==builds[0] for b in builds),'different candidate build')
    require(rows[0]['PNV0005_available']-rows[-1]['PNV0005_available']==65536+16,
            'retained stack plus allocator header must explain exact pool difference')
    report=dict(schema='si34-readonly-retained-native-task-stack/1',tool=pin(__file__),
        raw=pin(a.raw),build=builds[0],endpoints=rows,
        conclusion='The retained 65536-byte payload is owned by registered native task TSK002F, suspended on PIPE UDP_CN_N. It is not an unreferenced Python arena.',
        payload_bytes=65536,allocator_header_bytes=16,
        task_creation_call_not_observed=True,task_teardown_requirement_not_established=True,
        USB_cache_or_leak_not_inferred=True,adjacent_SIG_event_is_not_current_wait_object=True,
        guest_execution=False,guest_state_modified=False,physical_hardware=False)
    a.output.parent.mkdir(parents=True,exist_ok=True);a.output.write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(report=pin(a.output),pointer=pointer,
        owner=rows[-1]['observation']['registered_stack_owner'])))


if __name__=='__main__':main()
