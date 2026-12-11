#!/usr/bin/env python3
"""Freeze original CM24 semaphore references and bounded lock-order slices.

Aligned raw-image references are candidates, not a proof about indirect calls,
computed pointers, exception paths, or all dynamically loaded clients.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct
from verify_si34_native_heap_probe import RAW_SHA,BASE
from verify_si2_runtime_state import pin

RANGES={
 'REL_table_methods':(0x104d0438,0x104d0fec),
 'REL_table_member_predicates':(0x104d0fec,0x104d1124),
 'REL_table_name_compare':(0x104e58e4,0x104e59e4),
 'REL_table_uppercase':(0x104210d8,0x104210e8),
 'REL_table_copy':(0x1042614c,0x10426168),
 'REL_list_adapters':(0x104e9240,0x104e9290),
 'REL_lookup_and_drive':(0x104e9400,0x104e96ac),
 'REL_mutex_adapters':(0x104e8eb0,0x104e8f10),
 'REL_mutex_release':(0x104e90d8,0x104e9138),
 'VFS_adapters_and_initialization':(0x1049aed8,0x1049afa8),
 'VFS_unmount':(0x10499c94,0x10499dd4),
 'VFS_remove_device':(0x10495c28,0x10495e74),
 'VFS_user_context':(0x104995f4,0x1049966c),
 'native_semaphore_release':(0x103a7964,0x103a79d8),
 'native_semaphore_obtain':(0x103a7aac,0x103a7b78),
 'native_resume':(0x1042a31c,0x1042a4e0),
}
TARGETS=[0x104e9240,0x104e9268,0x104e94ac,0x104e95bc,0x104e8eb0,0x104e90d8,
         0x104d03b0,0x104d03f4,0x1049aeec,0x1049aed8,0x11415f1c]+[0x114ccaf8+40*i for i in range(8)]

def main():
    from capstone import Cs,CS_ARCH_ARM,CS_MODE_ARM
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--raw',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
    a=p.parse_args();rawpin=pin(a.raw)
    if rawpin['sha256']!=RAW_SHA:raise ValueError('exact raw required')
    raw=a.raw.read_bytes();out=a.output;out.mkdir(parents=True,exist_ok=False)
    refs={x:dict(branches=[],aligned_pointers=[]) for x in TARGETS}
    for off in range(0,len(raw)-3,4):
        w=struct.unpack_from('<I',raw,off)[0];pc=BASE+off
        if w in refs:refs[w]['aligned_pointers'].append(pc)
        if w&0x0e000000==0x0a000000:
            delta=w&0xffffff
            if delta&0x800000:delta-=0x1000000
            target=(pc+8+4*delta)&0xffffffff
            if target in refs:refs[target]['branches'].append(dict(site=pc,word=w,link=bool(w&0x1000000)))
    md=Cs(CS_ARCH_ARM,CS_MODE_ARM);md.skipdata=True
    ranges={};assembly=[]
    for name,(lo,hi) in RANGES.items():
        data=raw[lo-BASE:hi-BASE];instructions=list(md.disasm(data,lo))
        calls=[dict(site=i.address,instruction=i.mnemonic,operand=i.op_str) for i in instructions
               if i.mnemonic in ('bl','blx')]
        ranges[name]=dict(start=lo,end=hi,sha256=hashlib.sha256(data).hexdigest(),calls=calls)
        assembly.extend([name,*[f'{i.address:08x}: {i.mnemonic} {i.op_str}' for i in instructions],''])
    table_targets={int(x['operand'][1:],16) for x in ranges['REL_table_methods']['calls']}
    expected={0x104d03b0,0x104d03f4,0x10429b58,0x104d0fec,0x104d10a8,0x104e58e4,0x1042614c}
    if table_targets!=expected:raise ValueError('table lock-region callees changed')
    if len(refs[0x104d03b0]['branches'])!=13 or len(refs[0x104d03f4]['branches'])!=13:
        raise ValueError('table adapter reference count changed')
    if [x['site'] for x in refs[0x104e94ac]['branches']]!=[0x104e9450] or refs[0x104e94ac]['aligned_pointers']:
        raise ValueError('direct drive-acquire callers changed')
    text=out/'original-lock-ranges.asm.txt';text.write_text('\n'.join(assembly))
    result=dict(schema='si34-native-namespace-queue-static/1',raw=rawpin,
        ranges=ranges,aligned_reference_candidates={hex(k):v for k,v in refs.items()},
        original_lock_order=[
            'REL lookup retains list while obtaining drive then serial; drive acquire has one direct caller at104e9450',
            'VFS unmount holds VFS2 across driver unmount, then uses VFS3/VFS1; device removal holds VFS3 into close callbacks',
            '13 table obtain/release users call only table predicates, currentTask, uppercase comparison and string copy inside their lock region',
            'native semaphore release dequeues and calls native TCC_Resume; preemption-disabled execute TASK and override114f8548!=1 return no immediate scheduling request',
        ],
        experimental_candidate_order='masked idle admission; zero-suspend obtains of VFS0..7; original list; drive; serial; owner-depth; restore I/F; original reverse release',
        original_table_mutex_retained=False,owner_recursion_changes_native_mutex_counts=False,
        indirect_calls_or_computed_pointers_proved_absent=False,
        unresolved=[
            'lower device completion callbacks that may acquire VFS locks while owner waits on their completion',
            'all IRQ/HISR paths; candidate treats nonordinary entry while active as explicit terminal diagnostic',
            'full genuine foreign task wait, owner release, native wake and subsequent file operation in the ordinary model',
            'temporary path mutation while serializer executes outside the publication lease',
        ],
        whole_OS_namespace_qualification=False,assembly=pin(text),source_unchanged=pin(a.raw)==rawpin,tool=pin(__file__))
    (out/'RESULT.json').write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps(dict(ranges=len(ranges),table_lock_users=13,whole_OS_namespace_qualification=False)))

if __name__=='__main__':main()
