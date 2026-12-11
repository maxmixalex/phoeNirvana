#!/usr/bin/env python3
"""Derive an explicit1648KiB initial candidate from an exact compiled1792KiB image.

Only the first-free literal and trailing initial canary change. Does not modify
a snapshot, NAND, live heap or production admission. Frozen parent is retained.
"""
import argparse
import json
from pathlib import Path
import struct

from si34_memory_fontbanks import pin,require
from si34_resident_tail_layout import BASE,RESERVE,EXPERIMENTAL_END,EXPERIMENTAL_KIB,verify_extent,verify_runtime_tail


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('runtime','image','output'):p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args();inputs=[pin(a.runtime),pin(a.image)]
    parent=json.loads(a.runtime.read_text());data=a.image.read_bytes()
    require(parent['schema']=='si3-native-resident-runtime/1' and parent['resident_reservation_kib']==1792 and
        parent['reserved_start']==RESERVE and parent['reserved_end']==0x116fc000 and
        all(pin(a.image)[k]==parent['model_image'][k]for k in ('bytes','sha256')),'exact compiled1792KiB parent')
    old_end=parent['reserved_end'];used_end=RESERVE+parent['used_resident_bytes']
    require(len(data)==old_end-BASE and struct.unpack_from('<I',data,0x1042ae90-BASE)[0]==old_end,
        'parent initial image extent/allocator literal')
    require(parent['tail_canary']==dict(address=used_end,bytes=old_end-used_end,value=0xa7) and
        data[used_end-BASE:]==bytes([0xa7])*(old_end-used_end),'parent complete tail canary')
    changed=bytearray(data[:EXPERIMENTAL_END-BASE])
    struct.pack_into('<I',changed,0x1042ae90-BASE,EXPERIMENTAL_END)
    contract=verify_extent(changed,EXPERIMENTAL_END,parent['private_ttbr'],parent['table_bytes'],
        parent['physical_pages'],parent['native_modules'],used_end)
    a.output.mkdir(parents=True,exist_ok=False)
    image=a.output/'runtime.model.bin';image.write_bytes(changed)
    runtime=dict(parent,model_image=pin(image),resident_reservation_kib=EXPERIMENTAL_KIB,
        reserved_end=EXPERIMENTAL_END,tail_canary=dict(address=used_end,bytes=EXPERIMENTAL_END-used_end,value=0xa7),
        experimental_resident_tail=contract,parent_compiled_runtime=pin(a.runtime),tail_builder=pin(__file__))
    runtime['patches']=[dict(x,after=struct.pack('<I',EXPERIMENTAL_END).hex(),
        reason='explicit experimental1648KiB initial resident reservation')if x['address']==0x1042ae90 else x
        for x in parent['patches']]
    verify_runtime_tail(runtime,changed)
    require(inputs==[pin(a.runtime),pin(a.image)],'parent inputs unchanged')
    (a.output/'runtime.json').write_text(json.dumps(runtime,indent=2)+'\n')
    (a.output/'RESULT.json').write_text(json.dumps(dict(passed=True,inputs=inputs,tool=pin(__file__),
        runtime=pin(a.output/'runtime.json'),image=pin(image),initial_literal_change=[old_end,EXPERIMENTAL_END],
        trailing_initial_canary_removed_bytes=old_end-EXPERIMENTAL_END,compiled_modules_unchanged=True,
        source_snapshot_modified=False,native_reclaimed_bytes_qualified=0,ordinary_UI_qualified=False),indent=2)+'\n')
    print(json.dumps(dict(passed=True,output=str(a.output),tail_guard_bytes=EXPERIMENTAL_END-used_end)))


if __name__=='__main__':main()
