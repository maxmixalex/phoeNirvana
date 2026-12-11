#!/usr/bin/env python3
"""Compare native backing placement on an exact accepted idle RAM copy.

No allocator, protection, split, merge or free service is replaced. Synthetic
caller/stack and payload patterns are test-only. Not ordinary UI qualification.
"""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import struct

from build_si34_python_arena import contract, PLACEMENT_STATS, MODULE_BASE, MODULE_BYTES, counter_regions
from si34_memory_fontbanks import BASE, RAW_SHA, pin, require
from si34_memory_pressure import pool_list
from si34_python_gc_observe import read_ram

PSMEM, ALLOCATE, FREE = 0x11482568, 0x103a9404, 0x104210e8
STACK, STOP = 0x24000000, 0x25000000
FORBIDDEN = {0x103a3704, 0x1042c340, 0x1042c090, 0x1042a014}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('raw','snapshot','parent-result','module','output'):
        p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args()
    raw=a.raw.read_bytes();require(hashlib.sha256(raw).hexdigest()==RAW_SHA,'exact CM24 raw')
    parent=json.loads(a.parent_result.read_text());snapshot_pin=pin(a.snapshot)
    require(parent.get('model_segment_accepted') is True and parent.get('returncode')==0,
        'accepted parent required')
    expected=parent['paired_state']['snapshot']
    require(all(snapshot_pin[k]==expected[k] for k in ('bytes','sha256')),'exact parent snapshot bytes')
    module=json.loads(a.module.read_text());blob=contract(module)
    require(module['schema']=='si34-native-python-arena-module/3','placement module required')
    ram,layout=read_ram(a.snapshot,parent['summary'])
    require(len(ram)==32<<20,'exact CM32 RAM')
    word=lambda data,at:struct.unpack_from('<I',data,at-BASE)[0]
    require(word(ram,0x1149a060)==word(ram,0x1149a068)==0,
        'captured idle task pointers required; do not fabricate scheduler state')
    pins=[pin(q) for q in (a.raw,a.snapshot,a.parent_result,a.module)]
    a.output.mkdir(parents=True,exist_ok=False)
    import unicorn as un
    from unicorn import arm_const as ar
    records=[];negative=[];all_hits=Counter();invalid=[];adapter_writes=[]
    mutable=[(module['symbols'][name],4*len(fields))for name,fields in counter_regions(module)]

    class View:
        def __init__(self,m):self.m=m
        def physical(self,address,n):return bytes(self.m.mem_read(address,n))

    def pool(m):
        data=bytes(m.mem_read(PSMEM,68));w=struct.unpack('<17I',data)
        state=pool_list(View(m),dict(address=hex(PSMEM),name='PSMEM',start=hex(w[8]),
            bytes=w[9],raw_hex=data.hex()))
        require(state['free_list_consistent'],'native free chain inconsistent')
        return state

    def ownership(m):
        s=pool(m)
        return dict(total=s['validated_total_free_payload'],largest=s['validated_largest_free_payload'],
            extents=sorted((n['address'],n['end'],n['status'],n['payload_bytes']) for n in s['nodes']))

    def machine():
        m=un.Uc(un.UC_ARCH_ARM,un.UC_MODE_ARM);m.ctl_set_cpu_model(ar.UC_CPU_ARM_926)
        m.mem_map(BASE,len(ram));m.mem_write(BASE,ram)
        m.mem_map(STACK,65536);m.mem_map(STOP,4096);m.mem_write(MODULE_BASE,blob)
        errors=[]
        def code(u,pc,size,_):
            if MODULE_BASE<=pc<pc+size<=MODULE_BASE+MODULE_BYTES:return
            if pc in FORBIDDEN or not BASE<=pc<pc+size<=BASE+len(raw) or \
                    bytes(u.mem_read(pc,size))!=raw[pc-BASE:pc-BASE+size]:
                errors.append(hex(pc));u.emu_stop();return
            all_hits[pc]+=1
        def bad(u,access,address,size,value,_):
            invalid.append(dict(pc=u.reg_read(ar.UC_ARM_REG_PC),address=address,size=size));return False
        def write(u,access,address,size,value,_):
            pc=u.reg_read(ar.UC_ARM_REG_PC)
            if not MODULE_BASE<=pc<MODULE_BASE+MODULE_BYTES:return
            if STACK<=address<=STACK+65536-size:return
            if any(start<=address<=start+length-size for start,length in mutable):return
            if address==PSMEM+52 and size==4:
                adapter_writes.append(dict(pc=pc,address=address,bytes=size,value=value));return
            errors.append('unexpected adapter write '+hex(address));u.emu_stop()
        m.hook_add(un.UC_HOOK_CODE,code);m.hook_add(un.UC_HOOK_MEM_INVALID,bad)
        m.hook_add(un.UC_HOOK_MEM_WRITE,write)
        return m,errors

    def call(m,errors,entry,*args,mask=0x13):
        regs=[getattr(ar,'UC_ARM_REG_R'+str(i))for i in range(12)]
        sp=STACK+0xff00
        m.reg_write(ar.UC_ARM_REG_CPSR,mask);m.reg_write(ar.UC_ARM_REG_SP,sp)
        m.reg_write(ar.UC_ARM_REG_LR,STOP)
        for r,v in zip(regs[4:],range(0xabc00004,0xabc0000c)):m.reg_write(r,v)
        for i,v in enumerate(args):
            if i<4:m.reg_write(regs[i],v)
            else:m.mem_write(sp+4*(i-4),struct.pack('<I',v))
        m.emu_start(entry,STOP,count=3000000,timeout=10000000)
        require(not errors and m.reg_read(ar.UC_ARM_REG_PC)==STOP and
            m.reg_read(ar.UC_ARM_REG_SP)==sp and m.reg_read(ar.UC_ARM_REG_CPSR)&0xff==mask and
            [m.reg_read(r)for r in regs[4:]]==list(range(0xabc00004,0xabc0000c)),
            'native return, instruction identity, stack, registers and interrupt mask')
        return m.reg_read(regs[0])

    def allocate(m,errors,entry,size,mask):
        out=STACK+0xe000;m.mem_write(out,bytes(4))
        status=call(m,errors,entry,PSMEM,out,size,0,mask=mask)
        pointer=struct.unpack('<I',m.mem_read(out,4))[0]
        require(status==0 and pointer and struct.unpack('<I',m.mem_read(pointer-4,4))[0]==PSMEM,
            'real native allocation and owner')
        return pointer

    try:
        for policy in ('native','best-fit-hint'):
            for order in ((0,1),(1,0)):
                for mask in (0x13,0xd3):
                    m,errors=machine();before=ownership(m)
                    entry=ALLOCATE if policy=='native' else module['symbols']['pnpy_place_allocate']
                    pointers=[];payloads=[]
                    for n,size in enumerate((1048576,524288)):
                        pointer=allocate(m,errors,entry,size,mask)
                        pattern=bytes([0x61+n])*size;m.mem_write(pointer,pattern)
                        pointers.append(pointer);payloads.append(pattern)
                    after=ownership(m)
                    require(after['total']==before['total']-1048576-524288-32,'two native block overheads')
                    out=STACK+0xe000;m.mem_write(out,struct.pack('<I',0x12345678))
                    require(call(m,errors,entry,PSMEM,out,1048576,0,mask=mask)==0xffffffe0 and
                        bytes(m.mem_read(out,4))==bytes(4) and ownership(m)==after,
                        'real exhausted contiguous request preserves native NU_NO_MEMORY and NULL')
                    for position,n in enumerate(order):
                        for i in order[position:]:
                            require(bytes(m.mem_read(pointers[i],len(payloads[i])))==payloads[i],
                                'live backing payload retained')
                        call(m,errors,FREE,pointers[n],mask=mask)
                    require(ownership(m)==before,'native free restores all pool extents/counters')
                    at=module['symbols']['pnpy_placement_stats']
                    counters=dict(zip(PLACEMENT_STATS,struct.unpack('<16I',m.mem_read(at,64))))
                    records.append(dict(policy=policy,free_order=list(order),CPSR=mask,pointers=pointers,
                        before=before,allocated=after,restored=ownership(m),placement_counters=counters,
                        insufficient_contiguous_request_bytes=1048576,native_no_memory_and_NULL_preserved=True))
        originals=[r['allocated']['largest']for r in records if r['policy']=='native']
        improved=[r['allocated']['largest']for r in records if r['policy']=='best-fit-hint']
        require(len(set(originals))==len(set(improved))==1 and improved[0]>originals[0],
            'placement must improve the frozen baseline contiguous extent')
        # Deliberate negative copies test the exact ARM scan, not allocation.
        for name in ('counter-mismatch','broken-backlink','broken-physical-backlink'):
            m,errors=machine();head=word(ram,PSMEM+52)
            if name=='counter-mismatch':address=PSMEM+44;value=word(ram,address)+4
            elif name=='broken-backlink':address=word(ram,head+16)+20;value=0
            else:address=word(ram,head)+4;value=0
            m.mem_write(address,struct.pack('<I',value));before=bytes(m.mem_read(PSMEM,68))
            result=call(m,errors,module['symbols']['pnpy_choose_extent'],PSMEM,524288)
            require(result==0 and bytes(m.mem_read(PSMEM,68))==before,'scan rejects without descriptor write')
            negative.append(dict(case=name,rejected=True,allocator_not_called=True))
        # Cross the scan limit with genuine native allocations and alternate
        # frees. A refused hint must still use the complete original DMC path.
        m,errors=machine();before=ownership(m);held=[]
        for i in range(528):
            pointer=allocate(m,errors,ALLOCATE,64,0x13)
            payload=bytes([i%251])*64;m.mem_write(pointer,payload);held.append((pointer,payload))
        for i in range(0,len(held),2):call(m,errors,FREE,held[i][0])
        fragmented=ownership(m);require(len(fragmented['extents'])>256,'real free ring crosses bounded scan limit')
        pointer=allocate(m,errors,module['symbols']['pnpy_place_allocate'],1048576,0x13)
        at=module['symbols']['pnpy_placement_stats']
        counters=dict(zip(PLACEMENT_STATS,struct.unpack('<16I',m.mem_read(at,64))))
        require(counters['no_fit_or_invalid_scan']==1 and counters['hints_applied']==0,
            'bounded scan refuses hint; genuine native allocation succeeds')
        call(m,errors,FREE,pointer)
        require(ownership(m)==fragmented,'large backing free restores the fragmented native owners')
        for i in range(1,len(held),2):
            pointer,payload=held[i]
            require(bytes(m.mem_read(pointer,64))==payload,'bounded scan preserves all retained native payloads')
            call(m,errors,FREE,pointer)
        require(ownership(m)==before,'bounded scan case restores all original native extents')
        negative.append(dict(case='native-fragmentation-exceeds-scan-bound',
            native_small_allocations=528,free_ring_nodes=len(fragmented['extents']),
            hint_refused=True,original_allocation_succeeded=True,all_original_extents_restored=True,
            placement_counters=counters))
        require(not invalid and pins==[pin(q['path'])for q in pins],'inputs unchanged; no invalid access')
        result=dict(schema='si34-python-native-placement-component/1',passed=True,inputs=pins,tool=pin(__file__),
            snapshot_layout=layout,cases=records,rejecting_controls=negative,
            native_largest_after_two_backings=originals[0],placement_largest_after_two_backings=improved[0],
            contiguous_gain_bytes=improved[0]-originals[0],same_backing_capacities=True,
            native_calls={hex(k):v for k,v in sorted(all_hits.items())},invalid_accesses=invalid,
            adapter_metadata_writes=adapter_writes,adapter_only_changes_declared_counters_stack_and_cursor=True,
            original_allocator_and_protection_instructions_executed=True,allocator_services_replaced=0,
            native_pool_links_split_merge_free_unchanged=True,original_inputs_unchanged=True,
            fixture_is_captured_idle_no_task=True,live_task_lock_contention_tested=False,
            ordinary_UI_qualified=False,Python_workload_qualified=False,Ndless_installed=False,
            physical_hardware=False,native_memory_reclaimed_bytes=0)
        (a.output/'RESULT.json').write_text(json.dumps(result,indent=2)+'\n')
        print(json.dumps({k:result[k]for k in ('passed','native_largest_after_two_backings',
            'placement_largest_after_two_backings','contiguous_gain_bytes')}))
    except Exception as e:
        (a.output/'FAILED.json').write_text(json.dumps(dict(error=str(e),cases=records,
            rejecting_controls=negative,invalid_accesses=invalid),indent=2)+'\n')
        raise


if __name__=='__main__':main()
