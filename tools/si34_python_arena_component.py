#!/usr/bin/env python3
"""Exercise Python allocator/GC-init/context destruction on copied native RAM.

Real native malloc, fixed partition, PSMEM DMC, memset, GC init/info, context
save/restore and destruction execute without service stubs. The constructor is
stopped immediately after gc_init, before filesystem/UI initialization. This is
component evidence, never ordinary cold/UI qualification.
"""
import argparse
import hashlib
import re
import json
from pathlib import Path
import struct

from build_si34_python_arena import contract, STATS, RESERVE_BYTES, allocation_tiers, load_module, verify_python_arena, observation_image
from si34_memory_fontbanks import BASE, RAW_SHA, pin, require
from si34_memory_font_render import ENDPOINT_SHA
from si34_memory_pressure import pool_list
from verify_si2_runtime_state import Snapshot, POOL_COUNT, POOL_HEAD
from si34_python_gc_observe import inspect, inspect_contexts, CTX

STACK,STOP=0x24000000,0x25000000
PSMEM,DEFAULT,SIZE=0x11482568,0x11330390,0x1132b4f4
ALLOCATE,FREE=0x103a9404,0x104210e8
GC_ALLOC,GC_FREE,GC_DISABLE,GC_ENABLE=0x103798dc,0x10379398,0x10395db4,0x10395dd8


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('raw','snapshot','module','output'):p.add_argument('--'+n,type=Path,required=True)
    p.add_argument('--ordinary-run',type=Path,help='accepted paired ordinary endpoint used as a copied-RAM component fixture')
    p.add_argument('--installed-module',type=Path,help='exact old module already installed in ordinary endpoint')
    p.add_argument('--expected-preexisting-arenas',type=int,choices=(0,2),default=2,
        help='0 only for an accepted Home fixture with zero live arena and zero module allocation calls')
    a=p.parse_args();require(pin(a.raw)['sha256']==RAW_SHA,'pinned original raw')
    module=json.loads(a.module.read_text());blob=contract(module);raw=a.raw.read_bytes()
    require(module['preferred_bytes']==1048576,'1 MiB test configuration')
    installed=None
    if a.ordinary_run:
        require(a.installed_module is not None,'ordinary fixture requires installed module')
        run=json.loads(a.ordinary_run.read_text())
        captured=run['paired_state']['snapshot'];actual=pin(a.snapshot)
        require(run['model_segment_accepted'] and run['clean_model_segment'] and run['returncode']==0 and
            all(captured[k]==actual[k]for k in ('bytes','sha256')),'accepted paired ordinary fixture content')
        from si34_python_gc_observe import read_ram
        ram,_=read_ram(a.snapshot,run['summary']);installed=load_module(a.installed_module)
        checked=observation_image(ram,installed)
        require(verify_python_arena(checked,installed)['passed'],'actual installed module/code binding')
    else:
        require(pin(a.snapshot)['sha256']==ENDPOINT_SHA,'pinned original component endpoint')
        snap=Snapshot(a.snapshot,dict(nand=4232,arm=204,cpu_events=4))
        ram=b''.join(snap.physical(BASE+i,65536)for i in range(0,32<<20,65536));snap.finish()
    inputs=[pin(x)for x in (a.raw,a.snapshot,a.module)]+([pin(a.ordinary_run),pin(a.installed_module)]if installed else [])
    protected={}
    if installed and a.expected_preexisting_arenas:
        pointers=[inspect(ram)['backing']['pointer']]
        last=struct.unpack_from('<I',ram,installed['symbols']['pnpy_stats']-BASE+28)[0]
        pointers.append(last)
        for pointer in set(pointers):
            for match in re.finditer(re.escape(struct.pack('<I',pointer)),ram):
                if match.start()%4:continue
                context=BASE+match.start()-0x274
                try:observed=inspect(ram,context)
                except ValueError:continue
                extent=observed['backing']['payload_extent_bytes']
                protected[pointer]=ram[pointer-BASE:pointer-BASE+extent]
        require(len(protected)==2,'this paired failure fixture must retain its two intact prior arenas')
    elif installed:
        require(struct.unpack_from('<I',ram,CTX+0x274-BASE)[0]==0 and
            struct.unpack_from('<I',ram,installed['symbols']['pnpy_stats']-BASE)[0]==0,
            'Home component fixture must have no live arena and no observed module allocations')
    a.output.mkdir(parents=True,exist_ok=False)
    import unicorn as un
    from unicorn import arm_const as ar
    regs=[getattr(ar,'UC_ARM_REG_R'+str(i))for i in range(13)]
    invalid=[];rows=[]
    def word(m,p):return struct.unpack('<I',m.mem_read(p,4))[0]
    def put(m,p,v):m.mem_write(p,struct.pack('<I',v))
    def machine(candidate):
        m=un.Uc(un.UC_ARCH_ARM,un.UC_MODE_ARM);m.ctl_set_cpu_model(ar.UC_CPU_ARM_926)
        m.mem_map(BASE,len(ram));m.mem_write(BASE,ram);m.mem_map(STACK,65536);m.mem_map(STOP,4096)
        def bad(u,access,address,size,value,ignored):
            invalid.append(dict(pc=u.reg_read(ar.UC_ARM_REG_PC),address=address,size=size));return False
        m.hook_add(un.UC_HOOK_MEM_INVALID,bad)
        if installed:
            for h in installed['hooks']:
                require(word(m,h['address'])==h['after'],'copied ordinary original module hook')
                put(m,h['address'],h['before'])
        if candidate:
            m.mem_write(module['module_start'],blob)
            for h in module['hooks']:
                require(word(m,h['address'])==h['before'],'component original hook')
                put(m,h['address'],h['after'])
        return m
    def call(m,address,*args):
        sp=STACK+0xff00;m.reg_write(ar.UC_ARM_REG_CPSR,0x13)
        m.reg_write(ar.UC_ARM_REG_SP,sp);m.reg_write(ar.UC_ARM_REG_LR,STOP)
        for r,v in zip(regs[4:12],range(0xacc00004,0xacc0000c)):m.reg_write(r,v)
        for i,v in enumerate(args):
            if i<4:m.reg_write(regs[i],v)
            else:put(m,sp+4*(i-4),v)
        m.emu_start(address,STOP,count=30000000,timeout=10000000)
        require(m.reg_read(ar.UC_ARM_REG_PC)==STOP and m.reg_read(ar.UC_ARM_REG_SP)==sp,'native return/stack')
        require([m.reg_read(r)for r in regs[4:12]]==list(range(0xacc00004,0xacc0000c)),'native callee-saved ABI')
        require(m.reg_read(ar.UC_ARM_REG_CPSR)&0xff==0x13,'native interrupt/mode state')
        return m.reg_read(regs[0])
    class View:
        def __init__(self,m):self.m=m
        def physical(self,p,n):return bytes(self.m.mem_read(p,n))
    def pools(m):
        n=word(m,POOL_COUNT);head=word(m,POOL_HEAD);at=head;seen=set();out=[]
        require(7<=n<=128,'bounded native pool count')
        for _ in range(n):
            require(at not in seen,'native descriptor cycle');seen.add(at)
            b=bytes(m.mem_read(at,68));w=struct.unpack('<17I',b)
            require(w[5]==0x44594e41,'native DYNA magic')
            out.append(pool_list(View(m),dict(address=hex(at),name=b[24:32].split(b'\0')[0].decode(),
                start=hex(w[8]),bytes=w[9],raw_hex=b.hex())));at=w[1]
        require(at==head and all(x['free_list_consistent']for x in out),'all native free chains')
        return out
    def inventory(m):
        for pointer,payload in protected.items():
            require(bytes(m.mem_read(pointer,len(payload)))==payload,'pre-existing document GC arena was changed')
        dynamic={x['descriptor']['name']:dict(free=x['validated_total_free_payload'],
            max=x['validated_largest_free_payload'],nodes=sorted((n['address'],n['end'],n['status'],n['payload_bytes'])
            for n in x['nodes']))for x in pools(m)}
        fixed=[]
        from si3_memory_layout import FIXED_TABLE
        for i in range(6):
            at=FIXED_TABLE+i*88 if i<5 else 0x1148263c
            w=struct.unpack('<22I',m.mem_read(at,88));require(w[3]==0x50415254,'native fixed magic')
            fixed.append(dict(address=at,available=w[9],allocated=w[10]))
        return dict(dynamic=dynamic,fixed=fixed)
    def stats(m):return dict(zip(STATS,struct.unpack('<'+str(len(STATS))+'I',m.mem_read(module['symbols']['pnpy_stats'],4*len(STATS)))))
    def selected_bytes(m):
        state=inventory(m)['dynamic']['PSMEM']
        return next((n for n in module['allocation_tiers_bytes']
            if state['free']>=n+RESERVE_BYTES+64 and state['max']>=n),262144)
    def gc_view(m):return inspect(bytes(m.mem_read(BASE,len(ram))))
    def gc_info(m):
        call(m,0x10379234,STACK+0xe000)
        return list(struct.unpack('<7I',m.mem_read(STACK+0xe000,28)))
    def auto_collect(m,enabled):
        address=GC_ENABLE if enabled else GC_DISABLE
        require(bytes(m.mem_read(address,36))==raw[address-BASE:address-BASE+36],
                'native gc enable/disable code matches exact raw')
        call(m,address)
        require(gc_view(m)['GC']['auto_collect']==int(enabled),'native GC mode transition')
    def constructor(m,expected_bytes,owner):
        default_before=word(m,SIZE);preferred_before=stats(m)['preferred_successes']
        sp=STACK+0xff00;m.reg_write(ar.UC_ARM_REG_CPSR,0x13)
        m.reg_write(ar.UC_ARM_REG_SP,sp);m.reg_write(ar.UC_ARM_REG_LR,STOP)
        for r,v in zip(regs[4:12],range(0xbcc00004,0xbcc0000c)):m.reg_write(r,v)
        m.reg_write(regs[0],0)
        m.emu_start(0x10374a54,0x10374aa8,count=30000000,timeout=10000000)
        require(m.reg_read(ar.UC_ARM_REG_PC)==0x10374aa8 and m.reg_read(ar.UC_ARM_REG_SP)==sp-80,
                'original initializer reached its unchanged gc_init return')
        context=m.reg_read(regs[9]);arena=word(m,CTX+0x274)
        observed=inspect(bytes(m.mem_read(BASE,len(ram))))
        require(context and observed['backing']['owner_descriptor']==owner and
            observed['backing']['payload_extent_bytes']==expected_bytes,'native exact allocation header/extent/owner')
        require(word(m,CTX+0x284)==(arena+expected_bytes)&~15,'selected end matches allocation extent')
        require(word(m,SIZE)==default_before,'global default or explicit-size input unchanged')
        if stats(m)['preferred_successes']!=preferred_before:
            require(observed['backing']['owner_free_counter']>=RESERVE_BYTES,
                'measured native free counter retains preferred reserve in this single-thread case')
        # Complete the original context copy operation, not a host metadata write.
        call(m,0x10373d88,context)
        require(bytes(m.mem_read(context,0x3a0))==bytes(m.mem_read(CTX,0x3a0)),'native context copy contains chosen boundaries')
        call(m,0x10379234,STACK+0xe000)
        info=list(struct.unpack('<7I',m.mem_read(STACK+0xe000,28)))
        gc=observed['GC'];require(info[:4]==[gc['total_bytes'],0,gc['total_bytes'],gc['total_bytes']//16],
            'original native gc_info agrees with independent empty allocation-map scan')
        return dict(context=context,arena=arena,expected_backing_bytes=expected_bytes,
            observed=observed,native_gc_info=info)
    try:
        for candidate in (False,True):
            m=machine(candidate);before=inventory(m)
            created=constructor(m,selected_bytes(m) if candidate else 262144,PSMEM)
            if candidate:
                allocated=call(m,0x103798dc,262144,0)
                require(created['observed']['GC']['pool_start']<=allocated and
                    allocated+262144<=created['observed']['GC']['pool_end'],
                    'real native GC can allocate the formerly impossible request')
                m.mem_write(allocated,bytes([0x63])*262144)
                call(m,0x10379234,STACK+0xe000)
                info=list(struct.unpack('<7I',m.mem_read(STACK+0xe000,28)))
                require(info[1]==262144,'native GC reports actual 256KiB allocation')
                require(bytes(m.mem_read(allocated,262144))==bytes([0x63])*262144,'GC payload integrity')
                call(m,0x10379398,allocated)
                call(m,0x10379234,STACK+0xe000)
                require(list(struct.unpack('<7I',m.mem_read(STACK+0xe000,28)))==created['native_gc_info'],
                    'native GC free restores the full arena')
                created['native_GC_262144_byte_request_allocated_and_freed']=True
            call(m,0x1013a834,created['context']);require(inventory(m)==before,'real destructor returns all blocks to exact owners')
            rows.append(dict(case='original-vs-candidate',candidate=candidate,created=created,
                stats=stats(m)if candidate else None,all_original_pool_extents_and_fixed_counts_restored=True))
        # On the original Home fixture, genuinely bound the largest native
        # extent to768KiB so the middle tier is independently exercised.
        m=machine(True);before=inventory(m)
        if before['dynamic']['PSMEM']['max']>=786432:
            held=[]
            for _ in range(128):
                state=inventory(m)['dynamic']['PSMEM'];size=state['max']
                if size<=786432:break
                request=size-786432-16
                if request<52:request=size
                require(call(m,ALLOCATE,PSMEM,STACK+0xe100,request,0)==0,'native middle-tier pressure allocation')
                pointer=word(m,STACK+0xe100);payload=bytes([0x58])*request
                m.mem_write(pointer,payload);held.append((pointer,payload))
            else:raise ValueError('middle tier fill bound')
            filled=inventory(m);require(selected_bytes(m)==786432,'middle tier is available with reserve')
            created=constructor(m,786432,PSMEM)
            require(stats(m)['tier1_successes']==1,'actual native768KiB tier success')
            require(inventory(m)['dynamic']['PSMEM']['free']>=RESERVE_BYTES,'measured native reserve after preferred success')
            call(m,0x1013a834,created['context']);require(inventory(m)==filled,'middle tier ownership restored')
            for pointer,payload in held:require(bytes(m.mem_read(pointer,len(payload)))==payload,'middle-tier held bytes preserved')
            for pointer,_ in reversed(held):call(m,FREE,pointer)
            require(inventory(m)==before,'middle-tier pressure cleanup exact')
            rows.append(dict(case='native-middle-tier768KiB',stats=stats(m),
                all_original_pool_extents_and_fixed_counts_restored=True))
        # Native realloc must preserve the old list storage on failure and copy
        # it on growth; this uses real GC code, not a Python exception shim.
        for candidate in (False,True):
            m=machine(candidate);before=inventory(m)
            created=constructor(m,selected_bytes(m) if candidate else 262144,PSMEM)
            auto_collect(m,False)
            old=call(m,GC_ALLOC,131072,0);barrier=call(m,GC_ALLOC,128,0)
            require(old and barrier,'native list-storage and adjacent-live-block allocations')
            payload=bytes([0x6b])*131072;m.mem_write(old,payload)
            grown=call(m,0x10379d34,old,262144,1)
            if candidate:
                require(grown and grown!=old,'adaptive GC growth moves past live barrier')
                require(bytes(m.mem_read(grown,131072))==payload,'native realloc preserves list-storage prefix')
                call(m,GC_FREE,grown)
            else:
                require(grown==0 and bytes(m.mem_read(old,131072))==payload,
                    'original small GC rejects growth without losing the old allocation')
                call(m,GC_FREE,old)
            call(m,GC_FREE,barrier);auto_collect(m,True)
            require(gc_info(m)==created['native_gc_info'],'native realloc/free restores GC capacity')
            call(m,0x1013a834,created['context']);require(inventory(m)==before,'reallocation case restores native owners')
            rows.append(dict(case='native-GC-list-storage-reallocation',candidate=candidate,
                old_bytes=131072,new_bytes=262144,adjacent_live_bytes=128,growth_succeeded=bool(grown),
                backing_bytes=created['expected_backing_bytes'],old_bytes_preserved=True,
                automatic_collection_and_Python_exception_not_tested=True,
                all_original_pool_extents_and_fixed_counts_restored=True))
        m=machine(True);before=inventory(m);held=[]
        # Actual native allocations reduce every >512KiB free extent. No pool
        # descriptors, free links, allocator return values or limits are forged.
        for _ in range(128):
            psmem=next(x for x in pools(m)if int(x['descriptor']['address'],16)==PSMEM)
            size=psmem['validated_largest_free_payload']
            if size<=524288:break
            request=size-524288-16
            if request<52:request=size
            require(call(m,ALLOCATE,PSMEM,STACK+0xe100,request,0)==0,'genuine bounded native fill allocation')
            ptr=word(m,STACK+0xe100);require(word(m,ptr-4)==PSMEM,'held allocation owner')
            payload=bytes([0x59])*request;m.mem_write(ptr,payload);held.append((ptr,payload))
        else:raise ValueError('native fill bound')
        filled=inventory(m);require(filled['dynamic']['PSMEM']['max']<1048576,'large request genuinely unavailable')
        expected=selected_bytes(m);created=constructor(m,expected,PSMEM)
        require(expected in (524288,262144),'fragmented policy has only512KiB or original fallback')
        require(stats(m)['preferred_successes']==int(expected>262144) and
            stats(m)['original_fallback_successes']==int(expected==262144),'native fragmented policy path')
        call(m,0x1013a834,created['context']);require(inventory(m)==filled,'fallback context destruction exact')
        for ptr,payload in held:require(bytes(m.mem_read(ptr,len(payload)))==payload,'held allocations intact')
        for ptr,_ in reversed(held):call(m,FREE,ptr)
        require(inventory(m)==before,'low-capacity test returns all original extents')
        rows.append(dict(case='genuine-fragmentation-adaptive-or-reserve-fallback',held_blocks=len(held),created=created,
            stats=stats(m),all_original_pool_extents_and_fixed_counts_restored=True))
        m=machine(True);before=inventory(m);held=[]
        # Consume native PSMEM payload, without forging its counter or links,
        # until even the smallest preferred tier cannot retain the reserve.
        for _ in range(128):
            state=inventory(m)['dynamic']['PSMEM']
            if state['free']<RESERVE_BYTES+524288+64:break
            request=min(state['max']-64,state['free']-(RESERVE_BYTES+524288-4096))&~3
            require(request>=52,'bounded reserve-pressure allocation')
            require(call(m,ALLOCATE,PSMEM,STACK+0xe100,request,0)==0,'native reserve-pressure allocation')
            pointer=word(m,STACK+0xe100);payload=bytes([0x57])*request
            m.mem_write(pointer,payload);held.append((pointer,payload))
        else:raise ValueError('reserve fill bound')
        filled=inventory(m);require(selected_bytes(m)==262144,'all preferred tiers reserve-denied')
        created=constructor(m,262144,PSMEM)
        require(stats(m)['reserve_skips']==3 and stats(m)['preferred_attempts']==0 and
            stats(m)['original_fallback_successes']==1,'reserve gate preserves complete original fallback')
        call(m,0x1013a834,created['context']);require(inventory(m)==filled,'reserve fallback releases native owners')
        for pointer,payload in held:require(bytes(m.mem_read(pointer,len(payload)))==payload,'reserve pressure bytes preserved')
        for pointer,_ in reversed(held):call(m,FREE,pointer)
        require(inventory(m)==before,'reserve-pressure cleanup restores every original extent')
        rows.append(dict(case='native-reserve-gate-original-fallback',reserve_bytes=RESERVE_BYTES,
            native_free_before_constructor=filled['dynamic']['PSMEM']['free'],stats=stats(m),
            all_original_pool_extents_and_fixed_counts_restored=True))
        m=machine(True);before=inventory(m);contexts=[]
        for _ in range(2):
            largest=inventory(m)['dynamic']['PSMEM']['max']
            contexts.append(constructor(m,selected_bytes(m),PSMEM))
        for created in contexts:
            call(m,0x103749b8,created['context'])
            require(word(m,CTX+0x274)==created['arena'],'native switching restores per-context arena')
            call(m,0x10379234,STACK+0xe000)
            require(list(struct.unpack('<7I',m.mem_read(STACK+0xe000,28)))==created['native_gc_info'],
                'native switched context has matching GC boundaries/table')
        for created in reversed(contexts):call(m,0x1013a834,created['context'])
        require(inventory(m)==before,'two contexts release exact native ownership')
        rows.append(dict(case='two-context-switch-and-reverse-destruction',contexts=contexts,
            stats=stats(m),all_original_pool_extents_and_fixed_counts_restored=True))
        # Measure allocatable GC capacity using the real native gc.disable API.
        # This is an explicit supported component mode: automatic root collection
        # and Python exception handling are not inferred from a raw GC NULL.
        m=machine(True);before=inventory(m)
        created=constructor(m,selected_bytes(m),PSMEM);auto_collect(m,False)
        capacity=gc_view(m)['GC']['total_bytes']
        require(call(m,GC_ALLOC,capacity+1,0)==0,'one byte above native GC capacity returns NULL')
        full=call(m,GC_ALLOC,capacity,0)
        require(full==created['observed']['GC']['pool_start'],'exact native GC capacity allocation')
        require(gc_info(m)[1:4]==[capacity,0,0],'native gc_info reports completely full arena')
        require(call(m,GC_ALLOC,1,0)==0,'full GC arena rejects a further byte')
        m.mem_write(full,bytes([0x72])*capacity)
        call(m,GC_FREE,full)
        require(gc_info(m)==created['native_gc_info'],'full-capacity GC release restores all blocks')
        chunk=(capacity//4)&~15;pieces=[]
        for index in range(4):
            pointer=call(m,GC_ALLOC,chunk,0)
            require(pointer!=0,'native GC quarter-capacity allocation')
            payload=bytes([0x40+index])*chunk;m.mem_write(pointer,payload)
            pieces.append((pointer,payload))
        for index in (0,2):call(m,GC_FREE,pieces[index][0])
        fragmented=gc_view(m)['GC']
        request=2*chunk
        require(fragmented['largest_free_bytes']<request<=fragmented['free_bytes'],
                'fragmentation leaves enough total free but no contiguous request')
        require(call(m,GC_ALLOC,request,0)==0,'fragmented native GC request fails despite total free')
        for index in (1,3):
            pointer,payload=pieces[index]
            require(bytes(m.mem_read(pointer,len(payload)))==payload,'fragmentation preserves live GC payload')
        replacements=[call(m,GC_ALLOC,chunk,0)for _ in range(2)]
        require(all(replacements) and len(set(replacements))==2,'freed native GC extents can be reused')
        for pointer in reversed(replacements):call(m,GC_FREE,pointer)
        for index in (3,1):call(m,GC_FREE,pieces[index][0])
        require(gc_info(m)==created['native_gc_info'],'fragmented GC cleanup restores complete capacity')
        auto_collect(m,True)
        call(m,0x1013a834,created['context']);require(inventory(m)==before,'capacity stress restores native owners')
        rows.append(dict(case='native-GC-capacity-fragmentation-and-reuse',
            backing_bytes=created['expected_backing_bytes'],actual_GC_capacity_bytes=capacity,
            metadata_and_alignment_bytes=created['expected_backing_bytes']-capacity,
            above_capacity_request_bytes=capacity+1,above_capacity_returned_NULL=True,
            exact_capacity_allocated_and_freed=True,full_arena_one_byte_returned_NULL=True,
            fragmented_free_bytes=fragmented['free_bytes'],fragmented_largest_free_bytes=fragmented['largest_free_bytes'],
            fragmented_failed_request_bytes=request,live_payloads_preserved=True,
            real_native_gc_disable_and_enable_executed=True,automatic_collection_not_tested=True,
            all_original_pool_extents_and_fixed_counts_restored=True))
        m=machine(True);before=inventory(m);contexts=[];payloads=[]
        for index in range(2):
            largest=inventory(m)['dynamic']['PSMEM']['max']
            created=constructor(m,selected_bytes(m),PSMEM)
            auto_collect(m,False)
            request=(created['observed']['GC']['total_bytes']//3)&~15
            pointer=call(m,GC_ALLOC,request,0);require(pointer!=0,'per-context live GC allocation')
            payload=bytes([0x91+index])*request;m.mem_write(pointer,payload)
            call(m,0x10373d88,created['context'])
            contexts.append(created);payloads.append((pointer,payload))
        for index in (0,1,0,1):
            call(m,0x103749b8,contexts[index]['context'])
            pointer,payload=payloads[index]
            require(gc_info(m)[1]==len(payload),'switched native context preserves actual GC usage')
            require(bytes(m.mem_read(pointer,len(payload)))==payload,'switched context preserves live objects')
        budget=inspect_contexts(bytes(m.mem_read(BASE,len(ram))),[CTX]+[c['context']for c in contexts])
        require(budget['unique_arena_count']==2 and budget['aliases_not_counted_as_additional_arenas']==1,
                'live global alias is not a third arena')
        # Ordinary native malloc remains independent of either private GC arena.
        native=call(m,0x10421120,4096);require(native!=0,'ordinary native malloc coexists with Python arenas')
        require(all(not c['arena']<=native<c['arena']+c['expected_backing_bytes'] for c in contexts),
                'native malloc does not borrow a live Python backing extent')
        m.mem_write(native,bytes([0xa5])*4096)
        for pointer,payload in payloads:require(bytes(m.mem_read(pointer,len(payload)))==payload,'native malloc preserves Python objects')
        call(m,FREE,native)
        for index in (0,1):
            call(m,0x103749b8,contexts[index]['context'])
            call(m,GC_FREE,payloads[index][0]);auto_collect(m,True)
            require(gc_info(m)==contexts[index]['native_gc_info'],'each context frees its own GC objects')
            call(m,0x10373d88,contexts[index]['context'])
        for created in contexts:call(m,0x1013a834,created['context'])
        require(inventory(m)==before,'forward mixed-capacity context destruction restores native owners')
        rows.append(dict(case='mixed-capacity-context-live-objects-and-native-malloc',
            actual_context_backing_bytes=[c['expected_backing_bytes']for c in contexts],
            observed_budget=budget,context_switches=4,ordinary_native_malloc_bytes=4096,
            forward_destruction=True,all_original_pool_extents_and_fixed_counts_restored=True))
        m=machine(True);before=inventory(m);cycles=[]
        for cycle in range(8):
            created=constructor(m,selected_bytes(m),PSMEM)
            requested=16*(cycle+1);pointer=call(m,GC_ALLOC,requested,0)
            require(pointer!=0,'repeated lifecycle native GC allocation')
            call(m,GC_FREE,pointer);call(m,0x1013a834,created['context'])
            require(inventory(m)==before,'repeated context lifecycle restores exact pools')
            cycles.append(dict(cycle=cycle+1,GC_requested_bytes=requested,
                backing_bytes=created['expected_backing_bytes']))
        rows.append(dict(case='repeated-context-allocation-and-destruction',cycles=cycles,
            stats=stats(m),all_original_pool_extents_and_fixed_counts_restored=True))
        for case in ('non-PSMEM-domain','explicit-other-default-size'):
            m=machine(True);before=inventory(m)
            if case=='non-PSMEM-domain':
                owner=int(next(x['descriptor']['address']for x in pools(m)
                    if x['descriptor']['name']=='SYSMEM'),16)
                call(m,0x1042110c,owner);requested=262144
            else:
                # The native CLI parser can set this global. This isolated fixture
                # models that supported alternate input; the module must not override it.
                owner=PSMEM;requested=524288;put(m,SIZE,requested)
            created=constructor(m,requested,owner)
            require(stats(m)['preferred_attempts']==0 and stats(m)['original_fallback_successes']==1,
                'other-domain or explicit-size input strictly uses original allocator')
            call(m,0x1013a834,created['context']);require(inventory(m)==before,'bypass destructor restores exact native ownership')
            rows.append(dict(case=case,created=created,stats=stats(m),
                copied_RAM_explicit_size_fixture=case=='explicit-other-default-size',
                all_original_pool_extents_and_fixed_counts_restored=True))
        require(not invalid and inputs==[pin(x['path'])for x in inputs],'inputs unchanged/no unmapped accesses')
    except Exception as e:
        (a.output/'FAILED.json').write_text(json.dumps(dict(schema='si34-python-arena-component-failure/1',
            error=str(e),completed=rows,invalid=invalid,inputs=inputs,tool=pin(__file__),
            ordinary_UI_qualified=False),indent=2)+'\n');raise
    report=dict(schema='si34-python-arena-native-component/1',passed=True,inputs=inputs,tool=pin(__file__),
        GC_observer=pin(Path(__file__).with_name('si34_python_gc_observe.py')),
        cases=rows,invalid=invalid,all_native_services_real=True,
        capacity_stress_native_control=dict(disable=GC_DISABLE,enable=GC_ENABLE,
            code_bound_to_exact_raw=True,automatic_collection_not_tested=True),
        initializer_execution_boundary=[0x10374a54,0x10374aa8],
        preexisting_arena_payloads_preserved=[dict(pointer=p,bytes=len(b),sha256=hashlib.sha256(b).hexdigest())for p,b in protected.items()],
        copied_ordinary_endpoint=bool(installed),original_pool_count=struct.unpack_from('<I',ram,POOL_COUNT-BASE)[0],
        expected_preexisting_arenas=a.expected_preexisting_arenas if installed else 0,
        ordinary_snapshot_content_identity_preserved=True,
        module_substitution_in_isolated_component_RAM_only=True,published_snapshot_unchanged=True,
        complete_UI_initializer_not_executed=True,original_context_save_restore_and_destructor_executed=True,
        ordinary_cold_or_UI_qualified=False,original_NAND_modified=False,physical_hardware=False)
    (a.output/'RESULT.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(passed=True,cases=len(rows),output=str(a.output/'RESULT.json'))))


if __name__=='__main__':main()
