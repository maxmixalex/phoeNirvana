#!/usr/bin/env python3
"""Record bounded original3.1 VFS/preemption disassembly and static xrefs.

Aligned ARM branch/data searches are candidates, not a complete indirect-call
closure. No OS function is invoked and no image bytes are changed.
"""
import argparse
import array
import hashlib
import json
from pathlib import Path
import struct

from read_stock_vfs import RAW_SHA,BASE,CODE_RANGES,check,pin

RANGES=dict(CODE_RANGES,**{
    'VFS_registration':(0x1036cbc4,0x1036d108),
    'VFS_mount':(0x1036c4ac,0x1036ca48),
    'VFS_file_open':(0x1036b11c,0x1036b1a4),
    'VFS_file_close':(0x1036b0c4,0x1036b11c),
    'VFS_descriptor_allocate':(0x1036e130,0x1036e234),
    'native_semaphore_obtain':(0x102719c4,0x10271aa0),
    'REL_handle_table_lock':(0x1039a8ec,0x1039a974),
    'REL_drive_lookup':(0x103b280c,0x103b2888),
    'REL_drive_list_lookup':(0x103b2e0c,0x103b2e80),
    'poweroff_directory_builder_only':(0x10011830,0x10011880),
    'sleep_then_off_task_terminate_only':(0x1019dc38,0x1019dc70),
})


def main():
    from capstone import Cs,CS_ARCH_ARM,CS_MODE_ARM
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--raw',type=Path,required=True)
    p.add_argument('--output-directory',type=Path,required=True);a=p.parse_args()
    source=pin(a.raw);check(source['sha256']==RAW_SHA,'original source identity')
    raw=a.raw.read_bytes();words=array.array('I');words.frombytes(raw[:len(raw)//4*4])
    starts={lo for lo,hi in RANGES.values()};branch_refs={x:[]for x in starts};pointer_refs={x:[]for x in starts}
    for i,word in enumerate(words):
        address=BASE+i*4
        if word in starts:pointer_refs[word].append(address)
        if word&0x0e000000==0x0a000000:
            disp=word&0xffffff;disp=disp if disp<0x800000 else disp-0x1000000
            target=address+8+disp*4
            if target in starts:branch_refs[target].append(dict(address=address,word=word,link=bool(word&0x1000000)))
    out=a.output_directory.resolve();out.mkdir(parents=True,exist_ok=False)
    disassembler=Cs(CS_ARCH_ARM,CS_MODE_ARM);disassembler.skipdata=True
    functions=[]
    for name,(lo,hi)in RANGES.items():
        data=raw[lo-BASE:hi-BASE];lines=[]
        for ins in disassembler.disasm(data,lo):
            lines.append(f'{ins.address:08x} {bytes(ins.bytes).hex():8} {ins.mnemonic:8} {ins.op_str}')
        path=out/(name+'.txt');path.write_text('\n'.join(lines)+'\n')
        functions.append(dict(name=name,start=lo,end=hi,sha256=hashlib.sha256(data).hexdigest(),
            disassembly=pin(path),aligned_ARM_B_BL_candidates=branch_refs[lo],aligned_u32_candidates=pointer_refs[lo]))
    literals={hex(a):struct.unpack_from('<I',raw,a-BASE)[0]for a in
        (0x1036d0f8,0x1036d410,0x1036e07c,0x1036d854,0x103950c8,0x103b2e7c,
         0x10271e70,0x10271e74,0x10271e78,0x10271e7c,0x10271e80)}
    result=dict(schema='si34-original-stock-VFS-static-closure-study/1',source=source,
        functions=functions,literal_values=literals,
        known_edges=[
            '10397a3c assembles29-word stack ops, calls1036cbc4; 10397b54..bbc are its literal pool',
            '1036cbc4 copies source ops into registered driver at+14; slots are0x88B,10bbe2b4 base',
            '1036c0b8 uses native lock2, validates one-letter mount and mount_refs1, calls mount.ops[8]',
            '10395004 checks REL initialization/registration, calls103b3028, then103b2714 only on zero status',
            '103b3028 requires drive.refs1 for full commit, counts active same-drive handles via1039ab6c',
            '103b3028 calls10399f98(drive,0) then native teardown only after commit success',
            '10399f98(drive,0) always calls1039c880(volume); nonzero flags can skip commit when disabled',
            '1036aeb0 fileflush resolves descriptor then calls ops[38]→10396060→10399f98(drive,20)',
            '10271dd4 native preemption8 clears execute-task byte1b;10 enables and can reschedule',
            '1036d858 obtains40B semaphore[index] with suspend=-1;1036d844 releases it'],
        known_gaps=['No full indirect/Thumb closure. Aligned data may look like ARM branches.',
            'No identified ordinary shutdown caller is proven to own and unmount liveA; absence of direct xrefs is not proof of absence.',
            'poweroff directory builder and SleepThenOff termination labels are only leads, not a filesystem shutdown path.',
            'The Unable to shutdown properly string at108a81e0 belongs to a1031cxxx connection/library path; not accepted as system-power evidence.',
            'Native wait/IRQ/HISR and application-cache ownership still require wholeOS execution and trace.',
            'Unconditional volume commit descendants include original REL/VBF/FFX/NTM; prior physical resident qualification is not a live stock scheduling lease.'],
        complete_static_closure=False,stock_handoff_qualified=False,physical_execution=False,
        source_unchanged=pin(a.raw)==source,tool=pin(Path(__file__)))
    (out/'RESULT.json').write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps(dict(report=pin(out/'RESULT.json'),functions=len(functions),complete_static_closure=False)))


if __name__=='__main__':main()
