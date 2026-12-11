#!/usr/bin/env python3
"""Run native CM24 capacity and the project budget in a fresh logical fixture.

The four reference inputs are hash-pinned by verify_nest_cm24_names. Setup and
teardown may write the newly created synthetic volume. Every capacity call is
independently checked for zero logical writes and unchanged volume generation.
No existing media is opened; no ordinary GUI, lease or durability claim is made.
"""
import argparse
import io
import json
from pathlib import Path
import struct
import sys
from elftools.elf.elffile import ELFFile
import verify_nest_cm24_names as fixture
from si2_stock31_service import pin

API = 0x104caed4

def main():
    parser = argparse.ArgumentParser(description=__doc__, add_help=False)
    parser.add_argument('--capacity-elf', type=Path, required=True)
    args, rest = parser.parse_known_args()
    helper = args.capacity_elf.resolve(strict=True)
    elf = ELFFile(io.BytesIO(helper.read_bytes()))
    assert elf.elfclass == 32 and elf.little_endian and elf['e_machine'] == 'EM_ARM'
    symbols = {s.name: s['st_value'] for s in elf.get_section_by_name('.symtab').iter_symbols()}
    segments = [(s['p_vaddr'], s['p_memsz'], s.data()) for s in elf.iter_segments()
                if s['p_type'] == 'PT_LOAD' and s['p_memsz']]
    assert segments and all(0x30200000 <= a < a+n <= 0x30204000 and len(data) <= n
                            for a,n,data in segments)

    def exercise(u, call, state):
        def word(a): return struct.unpack('<I', u.mem_read(a,4))[0]
        def half(a): return struct.unpack('<H', u.mem_read(a,2))[0]
        mount=0x114cc7d8; table=word(mount); drive=half(mount+22)
        assert table == 0x114cc29c and half(mount+20) == 0
        assert word(table+23*4) == API
        head=word(0x11415f24)
        assert 0x30010000 <= head <= state['heap']-0x224,hex(head)
        assert half(head+0x21c) == drive and word(head+0x220) == 1
        identity=[table,drive,head,word(table+23*4)]
        state['capacity_binding']=dict(mount=mount,table=table,drive=drive,head=head,
                                      slot23=API,source='actual original generic A mount')
        for a,n,data in segments:u.mem_write(a,data+bytes(n-len(data)))
        root=0x30007a00;out=0x30007b00
        u.mem_write(root,b'A:\\\0')
        rows=state['name_cases']=[]
        def native(address,*values):
            row=call(address,*values)
            assert row['completed'] and row['ABI_preserved'] and row['error'] is None,row
            assert not row['transport_delta'].get('2') and not row['transport_delta'].get(2),row
            assert row['generation_before']==row['generation_after'],row
            assert identity==[word(mount),half(mount+22),word(0x11415f24),word(table+23*4)]
            return fixture.signed(row['return'])
        u.mem_write(out,b'\xa5'*32)
        rc=native(API,drive,out,out+2,out+4,out+8)
        raw=bytes(u.mem_read(out,32));spc=raw[0];bps=struct.unpack_from('<H',raw,2)[0]
        available,total=struct.unpack_from('<II',raw,4)
        assert rc==0 and raw[1]==0xa5 and raw[12:]==b'\xa5'*20
        assert spc==1 and bps==2048 and total==8192 and 19<available<=total
        state['native_capacity']=dict(return_code=rc,cluster_bytes=spc*bps,
            available_clusters=available,total_clusters=total,available_bytes=available*spc*bps,
            reserve_clusters_already_withheld=26,output_canaries_preserved=True)
        rows.append(dict(case='original query',return_code=rc,writes=0))
        def budget(label,handle,amount,files,dirs,want):
            rc=native(symbols['pnnest_capacity_check'],API,handle,root,8192*2048,amount,files,dirs)
            assert rc==want,(label,rc,want)
            rows.append(dict(case=label,return_code=rc,drive=handle,bytes=amount,
                             files=files,directories=dirs,writes=0))
        budget('source zero workload',drive,0,0,0,0)
        budget('destination small file',drive,1,1,0,0)
        exact=(available-19)*2048
        budget('exact valid capacity',drive,exact,1,0,0)
        budget('one byte exceeds capacity',drive,exact+1,1,0,-6107)
        budget('unknown native handle',0xfffe,0,0,0,-6102)
        budget('reserved invalid handle',0xffff,0,0,0,-6101)
        state['readonly_capacity_cases']=rows
        state['capacity_helper']=pin(helper)
        state['ordinary_live_namespace_qualified']=False

    fixture.exercise=exercise
    sys.argv=[sys.argv[0],*rest]
    fixture.main()
    output=Path(rest[rest.index('--output')+1]).resolve()
    path=output/'RESULT.json'
    report=json.loads(path.read_text())
    report['schema']='phoe-nest-cm24-capacity-component/1'
    report['tool']=pin(__file__)
    report['fixture_tool']=pin(fixture.__file__)
    report['source_pins']=[pin(Path(__file__).resolve().parents[1]/p) for p in
                           ('src/nest/pn_nest_capacity.c','src/nest/pn_nest_capacity.h')]
    path.write_text(json.dumps(report,indent=2)+'\n')

if __name__=='__main__':main()
