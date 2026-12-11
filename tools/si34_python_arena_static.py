#!/usr/bin/env python3
"""Pin the CM24 Python constructor, local size carrier and native ownership ABI."""
import argparse
import array
import hashlib
import json
from pathlib import Path
import struct
from si34_memory_fontbanks import BASE, RAW_SHA, pin, require

RANGES={
    'ordinary_initializer':(0x10374a54,0x10374ce8),
    'existing_failure_checked_allocator':(0x114ff00c,0x114ff04c),
    'native_allocation_wrapper':(0x10329064,0x10329118),
    'gc_initializer':(0x10379844,0x103798dc),
    'context_save':(0x10373d88,0x10373d98),
    'context_restore':(0x103749b8,0x103749d8),
    'arena_getter':(0x10373d1c,0x10373d24),
    'context_destructor':(0x1013a834,0x1013a85c),
    'document_context_release_sites':(0x10058658,0x100586a0),
    'reset_context_replace':(0x1013a85c,0x1013a904),
    'separate_CLI_initializer':(0x103743e4,0x10374424),
    'CLI_heap_size_parser':(0x10373f0c,0x10373fd8),
    'requested_byte_counters':(0x10378774,0x10378974),
}
TARGETS={
    0x10374a54:[0x10138fb0,0x1013a814,0x1013a89c,0x1013beb0,0x1013bee0],
    0x10379844:[0x10374420,0x10374aa4],
    0x1013a834:[0x1005867c,0x10058694,0x1013a890],
    0x10373d1c:[0x1013a840],
    0x10373d88:[0x10138f74,0x1013a7dc,0x1013bc50,0x1013bd74,0x10374cac],
    0x103749b8:[0x10138f28,0x1013a7c8,0x1013bb40,0x1013bd40],
}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--raw',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
    a=p.parse_args();raw=a.raw.read_bytes();require(hashlib.sha256(raw).hexdigest()==RAW_SHA,'pinned CM24')
    words=array.array('I');words.frombytes(raw);direct={x:[]for x in TARGETS}
    for i,w in enumerate(words):
        if w&0x0e000000!=0x0a000000:continue
        d=(w&0xffffff)<<2
        if d&0x2000000:d-=0x4000000
        target=BASE+i*4+8+d
        if target in direct:direct[target].append(BASE+i*4)
    require(direct==TARGETS,'direct branch/caller inventory changed')
    from capstone import Cs,CS_ARCH_ARM,CS_MODE_ARM
    m=Cs(CS_ARCH_ARM,CS_MODE_ARM);m.skipdata=True
    code={}
    for name,(lo,hi)in RANGES.items():
        b=raw[lo-BASE:hi-BASE]
        code[name]=dict(start=lo,end=hi,sha256=hashlib.sha256(b).hexdigest(),
            disassembly=[dict(address=i.address,bytes=i.bytes.hex(),mnemonic=i.mnemonic,operands=i.op_str)
                for i in m.disasm(b,lo)])
    interval=[i for i in code['ordinary_initializer']['disassembly']if 0x10374a70<=i['address']<0x10374bb8]
    require(not any('r7' in i['operands']for i in interval),'r7 has an existing direct use before reuse')
    u32=lambda at:struct.unpack_from('<I',raw,at-BASE)[0]
    require(u32(0x10374a54)==0xe92d4ff0 and u32(0x10374cb8)==0xe8bd8ff0,
        'initializer saves/restores caller r7')
    require(u32(0x10374bb8)==0xe3a07001,'first following explicit r7 definition')
    result=dict(schema='si34-python-arena-static-ownership/1',passed=True,raw=pin(a.raw),tool=pin(__file__),
        code=code,direct_branch_inventory={hex(k):v for k,v in direct.items()},
        direct_inventory_is_not_proof_against_computed_or_external_callers=True,
        chosen_size_carrier=dict(register='r7',caller_saved_by_initializer=True,
            no_direct_use_interval=[0x10374a70,0x10374bb8],next_definition=0x10374bb8,
            native_call_preservation_separately_executed_in_component=True),
        context=dict(bytes=0x3a0,live_global=0x11413c14,save=0x10373d88,restore=0x103749b8,
            allocation_pointer_offset=0x274,allocation_table_bytes_offset=0x278,
            finalizer_table_offset=0x27c,pool_start_offset=0x280,pool_end_offset=0x284),
        destruction=dict(entry=0x1013a834,getter=0x10373d1c,free_wrapper=0x1032905c,
            underlying_native_free=0x104210e8,arena_first_then_context=True,
            document_owner_offsets=[0x144,0x148],owner_fields_zeroed_after_destructor=True,
            reset_calls_same_destructor=True),
        failure_cleanup=dict(existing_trampoline=0x114ff00c,
            context_allocation_failure_return_zero=0x114ff040,
            arena_allocation_failure_frees_context=0x114ff038,
            candidate_preferred_failure_has_no_allocation_to_release=True,
            fallback_retains_original_reclaim_retry_log_and_return_path=True,
            post_GC_original_UI_initialization_and_exception_semantics_unchanged=True,
            ordinary_constructor_and_exception_regression_still_required=True),
        separate_CLI_initializer_preserved=True,default_global=0x1132b4f4,
        default_bytes=u32(0x1132b4f4),CLI_can_change_default=True,
        candidate_bypasses_nondefault_size_and_non_PSMEM_domain=True,
        new_guest_execution=False,ordinary_UI_qualified=False,physical_hardware=False)
    with a.output.open('x')as f:f.write(json.dumps(result,indent=2)+'\n')
    print(json.dumps(dict(output=pin(a.output),passed=True,code_ranges=len(RANGES))))


if __name__=='__main__':main()
