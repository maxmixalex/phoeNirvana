#!/usr/bin/env python3
"""Exercise late boot-frame reuse with real native allocator code in copied RAM.

This explicit component fixture never resumes a whole-system snapshot, writes
media, or grants ordinary-boot/power/return qualification. Negative owner states
are fixture inputs, not observations of a running guest.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct

from build_si34_font_pages import contract, BOOT_FRAME, BOOT_FRAME_BYTES, MODULE_BASE
from read_si34_power_endpoint_v3 import read_endpoint
from si34_memory_fontbanks import pin, require
from si34_memory_pressure import pool_list
from verify_si2_runtime_state import observe_pools

BASE=0x10000000
STACK,STOP,OUT=0x24000000,0x25000000,0x24000080
MALLOC,FREE,ALLOCATE=0x10421120,0x104210e8,0x103a9404


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    for name in ('endpoint','previous-module','module','raw','output'):
        ap.add_argument('--'+name,type=Path,required=True)
    a=ap.parse_args()
    original=json.loads(a.previous_module.read_text());candidate=json.loads(a.module.read_text())
    old_blob,_=contract(original);new_blob,_=contract(candidate)
    binding=candidate['boot_frame_pool'];symbols=candidate['symbols']
    raw=a.raw.read_bytes()
    require(pin(a.raw)['sha256']==candidate['raw']['sha256'],'exact original allocator input')
    ram,_,provenance=read_endpoint(a.endpoint)
    old=original['symbols'];old_state=min(old['pnv_stats'],old['pnv_tags'])
    require(ram[MODULE_BASE-BASE:old_state-BASE]==old_blob[:old_state-MODULE_BASE],
            'previous running font module code differs')
    require(ram[BOOT_FRAME-BASE:BOOT_FRAME-BASE+BOOT_FRAME_BYTES]==bytes([0xa7])*BOOT_FRAME_BYTES,
            'input display frame is not cleared')
    for lo,hi in ((0x103a92b8,0x103a96fc),(FREE,MALLOC)):
        require(ram[lo-BASE:hi-BASE]==raw[lo-BASE:hi-BASE],'native allocator implementation changed')
    stats=ram[old['pnv_stats']-BASE:old['pnv_stats']-BASE+128]
    tags=ram[old['pnv_tags']-BASE:old['pnv_tags']-BASE+128]
    require(struct.unpack('<32I',stats)[4]==74,'input supplemental pools are not ready')
    display=json.loads(Path(binding['manifest']['path']).read_text())
    ds=display['symbols'];state=binding['display_state']
    observed_state=struct.unpack('<20I',ram[state-BASE:state-BASE+80])
    require(observed_state[0]==4 and observed_state[1]==0 and observed_state[8]==1,
            'input endpoint has not released its temporary display owner')
    changed=bytearray(ram)
    changed[MODULE_BASE-BASE:MODULE_BASE-BASE+len(new_blob)]=new_blob
    changed[symbols['pnv_stats']-BASE:symbols['pnv_stats']-BASE+128]=stats
    changed[symbols['pnv_tags']-BASE:symbols['pnv_tags']-BASE+128]=tags
    offset=symbols['pnv_malloc']-0x10421160-8
    struct.pack_into('<I',changed,0x10421160-BASE,0xeb000000|((offset>>2)&0xffffff))
    thread=struct.unpack_from('<I',ram,0x1149a060-BASE)[0]
    require(BASE<=thread<=BASE+len(ram)-64,'native current-task descriptor')
    stack_begin,stack_end=struct.unpack_from('<2I',ram,thread+36-BASE)
    require(BASE<=stack_begin<stack_end<=BASE+len(ram) and stack_end-stack_begin>=2048,
            'native current-task stack bounds')
    fixture_sp=(stack_end-64)&~7
    import unicorn as un
    from unicorn import arm_const as ar
    regs=[getattr(ar,'UC_ARM_REG_R'+str(i)) for i in range(13)]
    invalid=[]
    word=lambda m,p:struct.unpack('<I',m.mem_read(p,4))[0]
    def put(m,p,v):m.mem_write(p,struct.pack('<I',v))
    def machine():
        m=un.Uc(un.UC_ARCH_ARM,un.UC_MODE_ARM);m.ctl_set_cpu_model(ar.UC_CPU_ARM_926)
        m.mem_map(BASE,len(changed));m.mem_write(BASE,bytes(changed))
        m.mem_map(STACK,65536);m.mem_map(STOP,4096)
        def bad(u,access,address,size,value,ignored):
            invalid.append(dict(pc=u.reg_read(ar.UC_ARM_REG_PC),address=address,size=size));return False
        m.hook_add(un.UC_HOOK_MEM_INVALID,bad)
        return m
    def call(m,address,*args,cpsr=0x13):
        sp=fixture_sp;m.reg_write(ar.UC_ARM_REG_CPSR,cpsr)
        m.reg_write(ar.UC_ARM_REG_SP,sp);m.reg_write(ar.UC_ARM_REG_LR,STOP)
        for r,v in zip(regs[4:12],range(0xace00004,0xace0000c)):m.reg_write(r,v)
        for i,value in enumerate(args):
            if i<4:m.reg_write(regs[i],value)
            else:put(m,sp+4*(i-4),value)
        try:m.emu_start(address,STOP,count=30000000,timeout=10000000)
        except un.UcError as error:
            raise ValueError(dict(error=str(error),entry=hex(address),
                pc=hex(m.reg_read(ar.UC_ARM_REG_PC)),invalid=invalid[-4:])) from error
        require(m.reg_read(ar.UC_ARM_REG_PC)==STOP and m.reg_read(ar.UC_ARM_REG_SP)==sp,'component return')
        require([m.reg_read(r) for r in regs[4:12]]==list(range(0xace00004,0xace0000c)),'AAPCS preservation')
        require(m.reg_read(ar.UC_ARM_REG_CPSR)&0xff==cpsr&0xff,'IRQ/mode preservation')
        return m.reg_read(regs[0])
    def pools(m):
        class View:
            def physical(self,address,count):return bytes(m.mem_read(address,count))
        data=View()
        observed=observe_pools(data,max_pools=82)
        rows=[pool_list(data,p) for p in observed['pools']]
        require(all(p['free_list_consistent'] for p in rows),'native free-list integrity')
        require(not any('PNBOOT' in o['pools'] for o in observed['overlaps']),
                'boot extent overlaps another allocation domain')
        return rows
    def inventory(rows):
        return {p['descriptor']['name']:dict(free=p['validated_total_free_payload'],
            largest=p['validated_largest_free_payload'],nodes=sorted([
                {k:n[k] for k in ('address','end','status','payload_bytes')} for n in p['nodes']],
                key=lambda n:n['address'])) for p in rows}
    def receipt(m):return list(struct.unpack('<4I',m.mem_read(symbols['pnv_boot_pool'],16)))
    cases=[]
    negatives=[('cold',0,0,0,0x13),('temporary',1,BOOT_FRAME,0,0x13),
        ('temporary-even-with-marker',1,BOOT_FRAME,1,0x13),('LCD-call',2,0,1,0x13),
        ('native-without-release',3,0x119ec010,0,0x13),
        ('native-animation-still-live',3,0x119ec010,1,0x13),
        ('native-overlap',3,BOOT_FRAME,1,0x13),('released-with-live-frame',4,BOOT_FRAME,1,0x13),
        ('IRQ-masked',4,0,1,0xd3)]
    for name,phase,frame,cleared,cpsr in negatives:
        m=machine();put(m,state,phase);put(m,state+4,frame);put(m,state+32,cleared)
        before=inventory(pools(m));p=call(m,MALLOC,8192,cpsr=cpsr)
        require(p and not BOOT_FRAME<=p<BOOT_FRAME+BOOT_FRAME_BYTES,'negative fixture allocation')
        call(m,FREE,p,cpsr=cpsr)
        require(receipt(m)==[0,0,0,0] and inventory(pools(m))==before,'premature/reentrant pool creation')
        require(bytes(m.mem_read(BOOT_FRAME,BOOT_FRAME_BYTES))==bytes([0xa7])*BOOT_FRAME_BYTES,
                'premature donated-frame write')
        cases.append(dict(name=name,created=False,normal_allocation_and_free=True));del m
    for phase in (1,3):
        m=machine();put(m,symbols['pnv_boot_pool'],phase)
        before=inventory(pools(m));p=call(m,MALLOC,8192);require(p,'busy/failed fallback allocation')
        call(m,FREE,p);require(inventory(pools(m))==before and receipt(m)[1]==0,'busy/failed retried create')
        cases.append(dict(name='initializer-state-'+str(phase),created=False,normal_allocation_and_free=True));del m
    m=machine();before=inventory(pools(m))
    p=call(m,MALLOC,8192);require(p,'first ordinary malloc');call(m,FREE,p)
    ready=inventory(pools(m));boot=ready.pop('PNBOOT')
    require(ready==before and boot['free']==BOOT_FRAME_BYTES-40 and boot['largest']==BOOT_FRAME_BYTES-40,
            'native added payload or prior pool contents differ')
    require(receipt(m)[:3]==[2,1,0],'one successful native create')
    ready=inventory(pools(m));held=[]
    for i,size in enumerate((32768,65536,50000)):
        require(call(m,ALLOCATE,symbols['pnv_boot_control'],OUT,size,0)==0,'native donor allocation')
        p=word(m,OUT);require(BOOT_FRAME<=p and p+size<=BOOT_FRAME+BOOT_FRAME_BYTES,'donor bounds')
        data=bytes([0x31+i])*size;m.mem_write(p,data);held.append((p,data))
    for i in (1,0,2):
        p,data=held[i];require(bytes(m.mem_read(p,len(data)))==data,'live donated bytes changed')
        call(m,FREE,p)
    require(inventory(pools(m))==ready,'native free/coalescing did not restore pools')
    # Fill only the earlier eligible supplemental free extents through the
    # real allocator, making normal malloc reach the new pool in size order.
    # Existing application allocations are neither moved nor overwritten.
    earlier=[]
    for row in pools(m):
        descriptor=row['descriptor']
        if not descriptor['name'].startswith('PNV') or descriptor['bytes']>=BOOT_FRAME_BYTES:continue
        owner=int(descriptor['address'],16)
        for _ in range(16):
            row=next(r for r in pools(m) if int(r['descriptor']['address'],16)==owner)
            count=row['validated_largest_free_payload']
            if count<65536:break
            require(call(m,ALLOCATE,owner,OUT,count,0)==0,'hold earlier supplemental extent')
            earlier.append(word(m,OUT))
        else:raise ValueError('earlier supplemental hold bound')
    p=call(m,MALLOC,65536)
    require(BOOT_FRAME<=p and p+65536<=BOOT_FRAME+BOOT_FRAME_BYTES and receipt(m)[3]>0,
            'normal malloc did not use reclaimed pool')
    call(m,FREE,p)
    require(call(m,ALLOCATE,symbols['pnv_boot_control'],OUT,BOOT_FRAME_BYTES-40,0)==0,'full donor allocation')
    held=word(m,OUT);payload=bytes([0x69])*(BOOT_FRAME_BYTES-40);m.mem_write(held,payload)
    p=call(m,MALLOC,65536);require(p and not BOOT_FRAME<=p<BOOT_FRAME+BOOT_FRAME_BYTES,'full pool fallback')
    call(m,FREE,p)
    require(bytes(m.mem_read(held,len(payload)))==payload,'fallback changed held donor content')
    call(m,FREE,held)
    for p in reversed(earlier):call(m,FREE,p)
    require(inventory(pools(m))==ready,'full donor fallback and earlier pools native free')
    for i in range(64):
        p=call(m,MALLOC,8192+i*16);require(p,'repeat normal allocation');call(m,FREE,p)
    require(receipt(m)[:3]==[2,1,0] and inventory(pools(m))==ready,'duplicate registration or allocation leak')
    require(call(m,ALLOCATE,symbols['pnv_boot_control'],OUT,BOOT_FRAME_BYTES-40,0)==0,'display nonownership hold')
    held=word(m,OUT);m.mem_write(held,payload)
    # These exact released-owner paths return before MMIO/native LCD calls.
    call(m,ds['pnna_tick']);require(call(m,ds['pnna_error'],1)==0,'released display error')
    require(call(m,ds['pnna_before_copy'],BOOT_FRAME,0x119ec010,BOOT_FRAME_BYTES)==0,'released display copy')
    require(call(m,ds['pnna_take'],0x11810000,0x82d,2,0,cpsr=0xd3)==0,'released owner reacquired')
    require(bytes(m.mem_read(held,len(payload)))==payload,'released display wrote donated payload')
    call(m,FREE,held);require(inventory(pools(m))==ready,'display checks changed pool ownership')
    cases.append(dict(name='released-owner-native-lifecycle',create_receipt=receipt(m),
        added_free_payload=boot['free'],allocate_fill_free_and_coalesce=True,
        normal_malloc_selected_new_pool=True,earlier_native_allocations_held=len(earlier),
        full_pool_fallback=True,repeat_malloc_free_count=64,released_display_writes=False))
    del m
    m=machine();p=call(m,MALLOC,8192);require(p,'fresh module initialization');call(m,FREE,p)
    require(receipt(m)[:3]==[2,1,0] and inventory(pools(m))==ready,'fresh component initialization')
    cases.append(dict(name='fresh-component-copy',created_once=True,whole_system_restart=False));del m
    require(not invalid,'invalid component memory access')
    report=dict(schema='si34-boot-frame-native-pool-component/1',passed=True,
        endpoint=pin(a.endpoint),endpoint_provenance=provenance,previous_module=pin(a.previous_module),
        module=pin(a.module),raw=pin(a.raw),input_RAM_sha256=hashlib.sha256(ram).hexdigest(),
        original_display_state=list(observed_state),cases=cases,
        component_call_stack=dict(task=thread,begin=stack_begin,end=stack_end,sp=fixture_sp,
            descriptor_unchanged=True,stack_check_body_unmodified=True),
        actual_native_create_allocate_free_bodies=True,normal_malloc_dynamic_call_bound=True,
        native_create_failure_return_exercised=False,
        fixture_state_changes_explicit=True,whole_system_model_executed=False,
        ordinary_boot_sleep_wake_return_verified=False,qualified_product_gain_bytes=0,
        observed_component_added_free_payload=boot['free'],invalid_memory_accesses=invalid,
        tool=pin(__file__))
    a.output.parent.mkdir(parents=True,exist_ok=True)
    with a.output.open('x') as f:json.dump(report,f,indent=2);f.write('\n')
    print(json.dumps(dict(passed=True,cases=len(cases),component_added_free_payload=boot['free'],
        qualified_product_gain_bytes=0,report=str(a.output))))


if __name__=='__main__':main()
