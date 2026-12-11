#!/usr/bin/env python3
"""Pin the exact native PSMEM publication boundary used by lazy font pools."""
import argparse
import array
import hashlib
import json
from pathlib import Path
import struct

from si34_memory_fontbanks import BASE,font_records,pin,require


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--raw',type=Path,required=True);ap.add_argument('--output',type=Path,required=True)
    a=ap.parse_args();raw=a.raw.read_bytes();font_records(raw)
    from capstone import Cs,CS_ARCH_ARM,CS_MODE_ARM
    md=Cs(CS_ARCH_ARM,CS_MODE_ARM)
    word=lambda p:struct.unpack_from('<I',raw,p-BASE)[0]
    require(word(0x11330390)==0x114825f0,'raw default is early SYSMEM')
    require(word(0x101b7c4c)==0x11482568 and word(0x101b7c50)==0x10b5f2cc,'PSMEM ctor literals')
    require(raw[0x10b5f2cc-BASE:0x10b5f2cc-BASE+8]==b'PSMEM\0\0\0','native PSMEM name')
    require(not word(0x11486a5c) and not word(0x11486a68),'raw native pool list uninitialized')
    words=array.array('I');words.frombytes(raw);setters=[]
    for i,w in enumerate(words):
        if w&0x0e000000!=0x0a000000:continue
        delta=(w&0xffffff)<<2
        if delta&0x2000000:delta-=0x4000000
        if BASE+i*4+8+delta==0x1042110c:setters.append(BASE+i*4)
    require(setters==[0x101b783c],'default allocator setter direct caller set changed')
    regions=[]
    for name,start,end in [
        ('FS and PSMEM successful creation and default publication',0x101b7aa8,0x101b7b24),
        ('common default-pool publication call',0x101b7830,0x101b7840),
        ('ordinary malloc default setter',0x1042110c,0x10421120),
        ('ordinary malloc fixed and dynamic paths',0x10421120,0x104211a4),
        ('native DMC create core',0x103a92b8,0x103a9404),
        ('separate FS allocator default setter, not DMC create',0x104950fc,0x10495110)]:
        code=[]
        for p in range(start,end,4):
            rows=list(md.disasm(raw[p-BASE:p-BASE+4],p))
            code.append(dict(address=p,word=hex(word(p)),mnemonic=rows[0].mnemonic if rows else None,
                operands=rows[0].op_str if rows else None))
        regions.append(dict(name=name,start=start,end=end,sha256=hashlib.sha256(raw[start-BASE:end-BASE]).hexdigest(),instructions=code))
    report=dict(schema='si34-font-pool-native-startup-gate/1',raw=pin(a.raw),tool=pin(__file__),
        raw_default_pointer_slot=0x11330390,raw_default_pool=0x114825f0,
        required_PSMEM_descriptor=0x11482568,successful_create_call=0x101b7b04,
        successful_result_branch=0x101b7b10,default_publication_call=0x101b783c,
        default_setter=0x1042110c,all_matching_direct_setter_call_sites=setters,
        regions=regions,gate=['original==0x11482568','*(0x11330390)==original',
            'descriptor.magic==DYNA','descriptor.name==PSMEM','native pool count/head nonzero'],
        properties=[
            'Raw boot points ordinary malloc at SYSMEM, so no supplemental registration occurs there.',
            'Successful PSMEM creation returns before descriptor11482568 is selected and published through the setter.',
            'PSMEM creation failure publishes the earlier SYS pool; the exact PSMEM gate remains closed.',
            'A caller with an uninitialized/default-mismatched pool is forwarded to the unchanged native allocator; this module does not claim that calling original malloc before native initialization is valid.',
            'The native create core has no malloc call: it initializes caller-provided descriptor/extent and protects/links the native global list.',
            'Only lazy-initializer state claim/publication masks IRQ/FIQ; native create runs with the original caller interrupt state.',
            'A concurrent/reentrant call observing state1 uses original malloc without waiting; no lock or descriptor is recursively allocated.'],
        full_cold_boot_accepted=False,native_allocator_reclaimed_bytes=0)
    a.output.parent.mkdir(parents=True,exist_ok=True)
    with a.output.open('x') as f:f.write(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(raw_default='SYSMEM',new_pool_gate='PSMEM created and published',native_allocator_reclaimed_bytes=0)))


if __name__=='__main__':main()
