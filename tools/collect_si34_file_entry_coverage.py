#!/usr/bin/env python3
"""Pin CM24 common file-entry coverage and concrete bypass candidates.

The whole-image scan is a syntactic ARM B/BL and aligned-pointer scan. It does
not infer code reachability from data, close indirect edges, or certify an
exclusive namespace gate. No original bytes or runtime state are modified.
"""
import argparse
import array
import hashlib
import json
from pathlib import Path
from verify_si2_runtime_state import pin
from verify_si34_native_heap_probe import RAW_SHA, BASE

COMMON=0x104995f4
PREFIXES={
 0x104957f8:0x10495804,0x10495840:0x1049584c,0x10496604:0x10496624,
 0x1049681c:0x10496828,0x10496850:0x10496858,0x104968bc:0x104968c4,
 0x1049691c:0x10496928,0x104969a0:0x104969a8,0x104969f0:0x104969f8,
 0x10496a40:0x10496a48,0x10496aa0:0x10496aac,0x10496b34:0x10496b40,
 0x10496bec:0x10496c0c,0x10496c5c:0x10496c6c,0x10496ce8:0x10496cf4,
 0x10496db8:0x10496dc0,0x10496dfc:0x10496e08,0x10496e48:0x10496e58,
 0x10496e9c:0x10496eac,0x10496ef0:0x10496f00,0x10496f44:0x10496f50,
 0x10496f8c:0x10496f94,0x10496fcc:0x10496fd4,0x10497024:0x10497034,
 0x104970ac:0x104970c4,0x10499678:0x10499680,
}
BYPASS={
 'block_device_indirect_dispatches':(0x1049588c,0x10495abc),
 'device_registration_with_VFS3':(0x10495c2c,0x10495e98),
 'file_user_directory_callbacks':(0x10499470,0x104995f4),
 'file_user_directory_cleanup':(0x10499a70,0x10499c94),
 'filesystem_unmount_with_VFS2':(0x10499c94,0x1049a088),
 'filesystem_mount_with_VFS2':(0x1049a088,0x1049a6f0),
}

def main():
    from capstone import Cs,CS_ARCH_ARM,CS_MODE_ARM
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--raw',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
    a=p.parse_args();before=pin(a.raw)
    if before['sha256']!=RAW_SHA:raise ValueError('requires exact CM24 raw')
    out=a.output.resolve();out.mkdir(parents=True,exist_ok=False)
    raw=a.raw.read_bytes();words=array.array('I');words.frombytes(raw[:len(raw)//4*4])
    table=list(words[(0x104cd618-BASE)//4:(0x104cd684-BASE)//4])
    targets={COMMON,*table};refs={hex(t):dict(direct_ARM_branch_candidates=[],aligned_pointer_candidates=[]) for t in targets}
    for i,w in enumerate(words):
        site=BASE+4*i
        if w in targets:refs[hex(w)]['aligned_pointer_candidates'].append(hex(site))
        if w&0x0e000000==0x0a000000:
            d=w&0xffffff
            if d&0x800000:d-=0x1000000
            target=site+8+4*d
            if target in targets:refs[hex(target)]['direct_ARM_branch_candidates'].append(hex(site))
    if set(refs[hex(COMMON)]['direct_ARM_branch_candidates'])!={hex(x) for x in PREFIXES.values()}:
        raise ValueError('common-entry direct reference set changed')
    md=Cs(CS_ARCH_ARM,CS_MODE_ARM);prefixes=[];listing=[]
    for lo,call in PREFIXES.items():
        data=raw[lo-BASE:call-BASE+4];rows=list(md.disasm(data,lo))
        if sum(x.size for x in rows)!=len(data) or rows[-1].mnemonic!='bl' or rows[-1].op_str!='#'+hex(COMMON):
            raise ValueError('unexpected context prefix')
        if any(x.mnemonic.startswith('b') for x in rows[:-1]):raise ValueError('entry calls/branches before common context')
        prefixes.append(dict(entry=hex(lo),context_call=hex(call),bytes=len(data),
            sha256=hashlib.sha256(data).hexdigest(),prior_call_or_branch=False))
        listing.extend([f'common_entry_{lo:08x}',*[f'{x.address:08x}: {x.mnemonic} {x.op_str}' for x in rows],''])
    bypasses=[]
    for name,(lo,hi) in BYPASS.items():
        data=raw[lo-BASE:hi-BASE];rows=[]
        for pc in range(lo,hi,4):
            row=next(md.disasm(raw[pc-BASE:pc-BASE+4],pc),None)
            if row:rows.append(row)
        direct=[dict(site=hex(x.address),target=x.op_str[1:]) for x in rows
                if x.mnemonic=='bl' and x.op_str.startswith('#0x')]
        indirect=[dict(site=hex(x.address),instruction=x.mnemonic+' '+x.op_str) for x in rows
                  if (x.mnemonic=='blx' and not x.op_str.startswith('#')) or
                  (x.mnemonic=='ldr' and x.op_str.startswith('pc, [') and '[pc' not in x.op_str)]
        bypasses.append(dict(name=name,start=hex(lo),end=hex(hi),sha256=hashlib.sha256(data).hexdigest(),
            direct_calls=direct,indirect_dispatch_candidates=indirect,
            contains_common_context_call=any(x['target']==hex(COMMON) for x in direct)))
        listing.extend([name,*[f'{x.address:08x}: {x.mnemonic} {x.op_str}' for x in rows],''])
    (out/'original-entry-slices.asm.txt').write_text('\n'.join(listing)+'\n')
    report=dict(schema='si34-file-common-entry-and-bypass-coverage/1',raw=before,
        common_context=hex(COMMON),common_entry_prefixes=prefixes,bypass_slices=bypasses,
        REL_driver_table=dict(address=hex(0x104cd618),entries=[dict(offset=hex(i*4),entry=hex(t)) for i,t in enumerate(table)]),
        syntactic_reference_scan=refs,
        conclusions=[
          'All 26 direct ARM calls to common context follow only stack/register/argument operations in their listed native entry prefix.',
          'The common context call is before the first other call in these 26 entries; caller ancestors remain outside this prefix proof.',
          'Mount, unmount, block-device management and file-user directory cleanup have concrete indirect dispatch routes outside these prefixes.',
          'Most REL driver entries occur only in the native operations initializer in this syntactic scan; directory enumeration has direct internal callers.',
          'A common-context-only gate is insufficient as a whole-OS namespace barrier.',
          'Failing a foreign caller with a generic NU semaphore error is unsafe: original POSIX read/write map unrecognized negatives to zero.',
        ],gate_installed=False,all_indirect_edges_closed=False,IRQ_HISR_routes_closed=False,
        whole_OS_namespace_qualification=False,tool=pin(__file__),source_unchanged=pin(a.raw)==before)
    (out/'RESULT.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(common_entries=len(prefixes),bypass_slices=len(bypasses),output=str(out))))

if __name__=='__main__':main()
