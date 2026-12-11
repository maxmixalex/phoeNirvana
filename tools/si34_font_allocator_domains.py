#!/usr/bin/env python3
"""Execute native post-initialization default-pool changes in isolated RAM copies.

Original setter, malloc, DMC allocator and free machine code are executed without
service stubs. This verifies pool-domain semantics, not ordinary boot/UI admission.
"""
import argparse
import array
import hashlib
import json
from pathlib import Path
import struct

from build_si34_font_pages import contract
from si34_memory_fontbanks import BASE, RAW_SHA, pin, require
from si34_memory_font_render import ENDPOINT_SHA
from si34_memory_pressure import pool_list
from verify_si2_runtime_state import Snapshot, POOL_COUNT, POOL_HEAD

STACK, STOP = 0x24000000, 0x25000000
SETTER, MALLOC, FREE, ALLOCATE = 0x1042110c, 0x10421120, 0x104210e8, 0x103a9404
DEFAULT, PSMEM = 0x11330390, 0x11482568


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    for name in ('raw','snapshot','build','output'):
        ap.add_argument('--'+name,type=Path,required=True)
    a=ap.parse_args()
    require(pin(a.raw)['sha256']==RAW_SHA and pin(a.snapshot)['sha256']==ENDPOINT_SHA,'exact source pins')
    manifest_path=a.build/'MODULE.json';module=json.loads(manifest_path.read_text());contract(module)
    require(module['pool_registration_enabled'],'enabled lazy initialization module')
    plan=json.loads((a.build/'PLAN.json').read_text());symbols=module['symbols']
    raw=a.raw.read_bytes();binary=(a.build/'pages.bin').read_bytes()
    inputs=[pin(a.raw),pin(a.snapshot),pin(manifest_path),pin(a.build/'pages.bin')]
    snap=Snapshot(a.snapshot,dict(nand=4232,arm=204,cpu_events=4))
    ram=b''.join(snap.physical(BASE+i,65536)for i in range(0,32<<20,65536));snap.finish()
    a.output.mkdir(parents=True,exist_ok=False)
    import unicorn as un
    from unicorn import arm_const as ar
    registers=[getattr(ar,'UC_ARM_REG_R'+str(i))for i in range(13)]
    invalid=[];rows=[];failure_context={}

    def word(m,p):return struct.unpack('<I',m.mem_read(p,4))[0]

    def call(m,address,*args):
        sp=STACK+0xff00;m.reg_write(ar.UC_ARM_REG_CPSR,0x13)
        m.reg_write(ar.UC_ARM_REG_SP,sp);m.reg_write(ar.UC_ARM_REG_LR,STOP)
        for r,v in zip(registers[4:12],range(0xacc00004,0xacc0000c)):m.reg_write(r,v)
        for i,v in enumerate(args):
            if i<4:m.reg_write(registers[i],v)
            else:m.mem_write(sp+4*(i-4),struct.pack('<I',v))
        m.emu_start(address,STOP,count=30000000,timeout=10000000)
        require(m.reg_read(ar.UC_ARM_REG_PC)==STOP and m.reg_read(ar.UC_ARM_REG_SP)==sp,'native return')
        require([m.reg_read(r)for r in registers[4:12]]==list(range(0xacc00004,0xacc0000c)),'native AAPCS')
        require(m.reg_read(ar.UC_ARM_REG_CPSR)&0xff==0x13,'native IRQ/mode')
        return m.reg_read(registers[0])

    class View:
        def __init__(self,m):self.m=m
        def physical(self,p,n):return bytes(self.m.mem_read(p,n))

    def pools(m):
        count,head=word(m,POOL_COUNT),word(m,POOL_HEAD);address=head;seen=set();out=[]
        require(0<count<=81,'native pool count bound')
        for _ in range(count):
            require(address not in seen,'native descriptor cycle');seen.add(address)
            data=bytes(m.mem_read(address,68));w=struct.unpack('<17I',data)
            require(w[5]==0x44594e41,'native DYNA descriptor')
            d=dict(address=hex(address),previous=hex(w[0]),next=hex(w[1]),
                name=data[24:32].split(b'\0')[0].decode(),start=hex(w[8]),bytes=w[9],raw_hex=data.hex())
            out.append(pool_list(View(m),d));address=w[1]
        require(address==head and all(p['free_list_consistent']for p in out),'all native free-chain links')
        return out

    def inventory(m):
        return {p['descriptor']['name']:dict(free=p['validated_total_free_payload'],
            largest=p['validated_largest_free_payload'],nodes=sorted(
                [{k:n[k]for k in ('address','end','status','payload_bytes')}for n in p['nodes']],
                key=lambda x:x['address']))for p in pools(m)}

    def stats(m):return list(struct.unpack('<32I',m.mem_read(symbols['pnv_stats'],128)))

    def machine(candidate):
        m=un.Uc(un.UC_ARCH_ARM,un.UC_MODE_ARM);m.ctl_set_cpu_model(ar.UC_CPU_ARM_926)
        m.mem_map(BASE,len(ram));m.mem_write(BASE,ram);m.mem_map(STACK,65536);m.mem_map(STOP,4096)
        def bad(u,access,address,size,value,ignored):
            invalid.append(dict(pc=u.reg_read(ar.UC_ARM_REG_PC),address=address,size=size));return False
        m.hook_add(un.UC_HOOK_MEM_INVALID,bad)
        require(word(m,DEFAULT)==PSMEM and word(m,POOL_COUNT)==7,'accepted Home has original PSMEM and seven pools')
        require(bytes(m.mem_read(SETTER,20))==raw[SETTER-BASE:SETTER-BASE+20], 'exact original native setter')
        if candidate:
            m.mem_write(module['module_start'],binary)
            m.mem_write(plan['controls_address'],bytes(plan['controls_bytes']+plan['cache_bytes']))
            hook=next(x for x in module['hooks']if x['address']==0x10421160)
            require(word(m,hook['address'])==hook['before'],'original malloc BL')
            m.mem_write(hook['address'],struct.pack('<I',hook['after']))
            p=call(m,MALLOC,65536)
            require(p and word(m,POOL_COUNT)==81 and stats(m)[8]==2,'ordinary malloc creates all 74 pools')
            call(m,FREE,p)
        return m

    try:
        for domain in ('SYSMEM','FSMEM','nocache'):
            paired=[]
            for candidate in (False,True):
                m=machine(candidate);before=inventory(m);stat_before=stats(m)if candidate else None
                d=next(p['descriptor']for p in pools(m)if p['descriptor']['name'].lower()==domain.lower())
                owner=int(d['address'],16)
                call(m,SETTER,owner);require(word(m,DEFAULT)==owner,'genuine native setter publishes requested domain')
                call(m,SETTER,0);require(word(m,DEFAULT)==owner,'native NULL setter is no-op')
                pointer=call(m,MALLOC,24576)
                failure_context=dict(domain=domain,candidate=candidate,requested_original_pool=owner,
                    pointer=pointer,actual_owner=word(m,pointer-4)if pointer else None,
                    stats_before=stat_before,stats_after=stats(m)if candidate else None)
                require(pointer and word(m,pointer-4)==owner,'malloc preserves the non-PSMEM allocation domain')
                data=bytes([0x51])*24576;m.mem_write(pointer,data)
                require(bytes(m.mem_read(pointer,len(data)))==data,'domain data accessible')
                call(m,FREE,pointer);require(inventory(m)==before,'native free restores all pools')
                held=[]
                for _ in range(2048):
                    current=next(p for p in pools(m)if int(p['descriptor']['address'],16)==owner)
                    size=current['validated_largest_free_payload']
                    if size<24576:break
                    require(call(m,ALLOCATE,owner,STACK+0xe000,size,0)==0,'native allocation fills target-domain free block')
                    p=word(m,STACK+0xe000);require(word(m,p-4)==owner,'fill allocation owner')
                    payload=bytes([0x72])*size;m.mem_write(p,payload);held.append((p,payload))
                else:raise ValueError('bounded target-domain exhaustion')
                failed=call(m,MALLOC,24576)
                failure_context.update(exhausted_request_pointer=failed,held_blocks=len(held),
                    stats_after=stats(m)if candidate else None)
                require(failed==0,'exhausted non-PSMEM malloc must not spill into supplemental pools')
                errptr=call(m,0x1048e0e0);errno=word(m,errptr)
                require(errno==12,'original malloc sets ENOMEM')
                for p,payload in held:require(bytes(m.mem_read(p,len(payload)))==payload,'held native-domain data intact')
                for p,_ in reversed(held):call(m,FREE,p)
                call(m,SETTER,PSMEM);require(word(m,DEFAULT)==PSMEM,'native default restored')
                require(inventory(m)==before,'all domain/free extents restored after exhaustion')
                if candidate:require(stats(m)==stat_before,'non-PSMEM requests bypass supplemental policy and counters')
                paired.append(dict(candidate=candidate,descriptor=d,successful_request_bytes=24576,pointer=pointer,
                    exact_native_owner=owner,held_exhaustion_blocks=len(held),held_exhaustion_bytes=sum(len(v)for _,v in held),
                    exhausted_request_pointer=failed,errno=errno,all_held_data_intact=True,all_pools_restored=True,
                    native_setter_and_null_noop_executed=True,supplemental_stats_unchanged=True if candidate else None))
            require(paired[0]['pointer']==paired[1]['pointer'] and
                    paired[0]['held_exhaustion_bytes']==paired[1]['held_exhaustion_bytes'],
                    'original and candidate use identical target-domain bytes')
            rows.append(dict(domain=domain,cases=paired));print(json.dumps(dict(domain=domain,passed=True)),flush=True)
        m=machine(True);before=inventory(m);call(m,SETTER,PSMEM)
        small=call(m,MALLOC,24576);small_owner=word(m,small-4)
        require(plan['controls_address']<=small_owner<plan['controls_address']+74*68,'PSMEM small request still uses supplemental pool')
        large=call(m,MALLOC,512*1024);require(large and word(m,large-4)==PSMEM,'PSMEM large request retains original domain')
        call(m,FREE,large);call(m,FREE,small);require(inventory(m)==before,'PSMEM positive-case ownership restored')
        positive=dict(small_request=24576,small_owner=small_owner,large_request=512*1024,large_owner=PSMEM,all_pools_restored=True)
        require(not invalid and all(pin(p['path'])==p for p in inputs),'no invalid memory access or changed inputs')
    except Exception as e:
        (a.output/'FAILED.json').write_text(json.dumps(dict(schema='si34-font-allocator-domain-failure/1',
            inputs=inputs,tool=pin(__file__),error=str(e),context=failure_context,completed=rows,invalid=invalid,
            copied_RAM_component_only=True,ordinary_model_run_requalified=False),indent=2)+'\n')
        raise
    words=array.array('I');words.frombytes(raw);direct=[]
    for i,w in enumerate(words):
        if w&0x0e000000!=0x0a000000:continue
        delta=(w&0xffffff)<<2
        if delta&0x2000000:delta-=0x4000000
        if BASE+i*4+8+delta==SETTER:direct.append(BASE+i*4)
    require(direct==[0x101b783c],'pinned direct-setter caller set')
    record=dict(schema='si34-font-native-allocator-domain-contract/1',inputs=inputs,tool=pin(__file__),passed=True,
        native_default_setter=SETTER,native_default_global=DEFAULT,default_global_literal_addresses=[BASE+i*4 for i,w in enumerate(words)if w==DEFAULT],
        matching_direct_setter_calls=direct,ordinary_static_caller_is_startup_only=True,
        direct_caller_inventory_does_not_prove_external_or_computed_calls_impossible=True,
        original_setter_accepts_any_nonzero_descriptor=True,separate_FS_default_global=0x11332044,
        actual_post_initialization_setter_changes_and_allocations=rows,PSMEM_positive=positive,
        original_malloc_DMC_free_and_setter_execute_without_service_stubs=True,
        all_native_pool_free_chains_consistent=True,invalid=invalid,
        copied_RAM_component_only=True,full_model_cold_or_UI_qualified=False,physical_hardware=False)
    (a.output/'RESULT.json').write_text(json.dumps(record,indent=2)+'\n')
    print(json.dumps(dict(passed=True,native_non_PSMEM_domains=3,PSMEM_positive=True,all_pools_restored=True)))


if __name__=='__main__':main()
