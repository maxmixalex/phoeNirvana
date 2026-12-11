#!/usr/bin/env python3
"""Measure original native and actual SDK malloc around Python backing placement.

The SDK's ARM malloc/free execute unchanged. Only SVC5/6 use an explicit test
dispatcher to the original native entries. This is not an installed Ndless
runtime or an application/UI run. All allocator services execute real ARM code.
"""
import argparse
import hashlib
import io
import json
from pathlib import Path
import struct

from build_si34_python_arena import contract, MODULE_BASE, MODULE_BYTES
from si34_memory_fontbanks import BASE, RAW_SHA, pin, require
from si34_memory_pressure import pool_list
from si34_python_gc_observe import read_ram
from verify_si2_runtime_state import POOL_COUNT, POOL_HEAD

PSMEM, DMC, MALLOC, FREE = 0x11482568, 0x103a9404, 0x10421120, 0x104210e8
STACK, STOP = 0x24000000, 0x25000000
REQUESTS = (262144, 524288, 614400, 786432, 1048576)
FORBIDDEN = {0x103a3704, 0x1042c340, 0x1042c090, 0x1042a014}


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    names=('raw','snapshot','parent-result','runtime','runtime-image','module',
           'sdk-elf','sdk-build','sdk-syscalls','output')
    for name in names:ap.add_argument('--'+name,type=Path,required=True)
    a=ap.parse_args();inputs=[pin(getattr(a,n.replace('-','_')))for n in names if n!='output']
    same=lambda x,y:all(x[k]==y[k]for k in ('bytes','sha256'))
    require(pin(a.raw)['sha256']==RAW_SHA,'exact CM24 raw')
    parent=json.loads(a.parent_result.read_text());runtime=json.loads(a.runtime.read_text())
    require(parent.get('model_segment_accepted') is True and parent.get('clean_model_segment') is True and
        parent.get('returncode')==0 and same(parent['paired_state']['snapshot'],pin(a.snapshot)),
        'accepted exact paired snapshot')
    require(same(runtime['model_image'],pin(a.runtime_image)) and
        runtime['stock_raw']['sha256']==RAW_SHA,'exact baseline runtime image')
    ram,layout=read_ram(a.snapshot,parent['summary']);image=a.runtime_image.read_bytes()
    word=lambda data,at:struct.unpack_from('<I',data,at-BASE)[0]
    require(len(ram)==32<<20 and word(ram,0x1149a060)==word(ram,0x1149a068)==0,
        'captured idle CM32 fixture; no fabricated scheduler state')
    module=json.loads(a.module.read_text());blob=contract(module)
    require(module['schema'].endswith('/3'),'explicit experimental placement module')
    build=json.loads(a.sdk_build.read_text());sdk_pin=pin(a.sdk_elf);syscalls_pin=pin(a.sdk_syscalls)
    require(build['build_completed'] and build['target']=='ndless-c' and
        any(same(sdk_pin,p)for p in build['artifacts']) and
        any(same(syscalls_pin,p)for p in build['sdk_files_before']), 'SDK ELF/header frozen build identity')
    require('#define e_malloc 5' in a.sdk_syscalls.read_text() and
        '#define e_free 6' in a.sdk_syscalls.read_text(),'public SDK SVC numbers')
    from elftools.elf.elffile import ELFFile
    import unicorn as un
    from unicorn import arm_const as ar
    sdk=ELFFile(io.BytesIO(a.sdk_elf.read_bytes()))
    symbols={s.name:s['st_value']for s in sdk.get_section_by_name('.symtab').iter_symbols()}
    segments=[s for s in sdk.iter_segments()if s['p_type']=='PT_LOAD' and s['p_memsz']]
    require(len(segments)==1 and segments[0]['p_vaddr']==0 and segments[0]['p_memsz']<1048576,
        'bounded original SDK test ELF')
    sdk_code=segments[0].data();sdk_bytes=segments[0]['p_memsz']
    a.output.mkdir(parents=True,exist_ok=False)
    cases=[];invalid=[];svc_calls=[];executed=set()
    regs=[getattr(ar,'UC_ARM_REG_R'+str(i))for i in range(12)]

    class View:
        def __init__(self,m):self.m=m
        def physical(self,p,n):return bytes(self.m.mem_read(p,n))

    def pools(m):
        w=lambda p:struct.unpack('<I',m.mem_read(p,4))[0]
        head=w(POOL_HEAD);at=head;count=w(POOL_COUNT);out={};seen=set()
        require(7<=count<=128,'native pool descriptor count')
        for _ in range(count):
            require(at not in seen,'native pool descriptor cycle');seen.add(at)
            b=bytes(m.mem_read(at,68));v=struct.unpack('<17I',b)
            require(v[5]==0x44594e41,'native DYNA pool')
            name=b[24:32].split(b'\0')[0].decode()
            s=pool_list(View(m),dict(address=hex(at),name=name,start=hex(v[8]),bytes=v[9],raw_hex=b.hex()))
            require(s['free_list_consistent'],'native reciprocal free chain')
            out[name]=dict(free=s['validated_total_free_payload'],largest=s['validated_largest_free_payload'],
                extents=sorted((n['address'],n['end'],n['status'],n['payload_bytes'])for n in s['nodes']))
            at=v[1]
        require(at==head,'complete native pool cycle')
        return out

    def machine():
        m=un.Uc(un.UC_ARCH_ARM,un.UC_MODE_ARM);m.ctl_set_cpu_model(ar.UC_CPU_ARM_926)
        m.mem_map(BASE,len(ram));m.mem_write(BASE,ram);m.mem_write(MODULE_BASE,blob)
        m.mem_map(STACK,65536);m.mem_map(STOP,4096)
        m.mem_map(0,(sdk_bytes+4095)&~4095);m.mem_write(0,sdk_code)
        errors=[]
        def code(u,pc,size,_):
            if MODULE_BASE<=pc<pc+size<=MODULE_BASE+MODULE_BYTES:
                expected=blob[pc-MODULE_BASE:pc-MODULE_BASE+size]
            elif 0<=pc<pc+size<=len(sdk_code):expected=sdk_code[pc:pc+size]
            elif BASE<=pc<pc+size<=BASE+len(image):expected=image[pc-BASE:pc-BASE+size]
            else:expected=None
            if pc in FORBIDDEN or expected is None or bytes(u.mem_read(pc,size))!=expected:
                errors.append(hex(pc));u.emu_stop();return
            executed.add(pc)
        def bad(u,access,address,size,value,_):
            invalid.append(dict(pc=u.reg_read(ar.UC_ARM_REG_PC),address=address,bytes=size));return False
        def svc(u,interrupt,_):
            resume=u.reg_read(ar.UC_ARM_REG_PC);instruction=struct.unpack('<I',u.mem_read(resume-4,4))[0]
            require(interrupt==2 and instruction in (0xef000005,0xef000006),'only public malloc/free SVC adapter')
            destination=MALLOC if instruction==0xef000005 else FREE
            svc_calls.append(dict(svc=instruction&0xffffff,native_entry=destination))
            u.reg_write(ar.UC_ARM_REG_LR,resume);u.reg_write(ar.UC_ARM_REG_PC,destination)
        m.hook_add(un.UC_HOOK_CODE,code);m.hook_add(un.UC_HOOK_MEM_INVALID,bad);m.hook_add(un.UC_HOOK_INTR,svc)
        return m,errors

    def call(m,errors,entry,*args):
        sp=STACK+0xff00;m.reg_write(ar.UC_ARM_REG_CPSR,0x13)
        m.reg_write(ar.UC_ARM_REG_SP,sp);m.reg_write(ar.UC_ARM_REG_LR,STOP)
        for r,v in zip(regs[4:],range(0xacc00004,0xacc0000c)):m.reg_write(r,v)
        for i,v in enumerate(args):m.reg_write(regs[i],v)
        m.emu_start(entry,STOP,count=3000000,timeout=10000000)
        require(not errors and m.reg_read(ar.UC_ARM_REG_PC)==STOP and m.reg_read(ar.UC_ARM_REG_SP)==sp and
            m.reg_read(ar.UC_ARM_REG_CPSR)&0xff==0x13 and
            [m.reg_read(r)for r in regs[4:]]==list(range(0xacc00004,0xacc0000c)),
            'real native/SDK instruction identity and complete ABI return: '+str(errors))
        return m.reg_read(regs[0])

    try:
        for policy in ('native','best-fit-hint'):
            for backing_count in (0,1,2):
                for api in ('native-libc','actual-SDK-libsyscalls'):
                    for requested in REQUESTS:
                        m,errors=machine();initial=pools(m);held=[]
                        entry=DMC if policy=='native' else module['symbols']['pnpy_place_allocate']
                        for i,size in enumerate((1048576,524288)[:backing_count]):
                            out=STACK+0xe000;m.mem_write(out,bytes(4))
                            require(call(m,errors,entry,PSMEM,out,size,0)==0,'actual Python-sized native backing allocation')
                            pointer=struct.unpack('<I',m.mem_read(out,4))[0]
                            pattern=bytes([0x41+i])*size;m.mem_write(pointer,pattern);held.append((pointer,pattern))
                        before=pools(m);sdk_api=api.startswith('actual')
                        allocated=call(m,errors,symbols['malloc']if sdk_api else MALLOC,requested)
                        owner=None;native_pointer=None;native_extent=None;alignment_offset=0
                        if allocated:
                            if sdk_api:
                                alignment_offset=m.mem_read(allocated-1,1)[0]
                                require(1<=alignment_offset<=8 and allocated%8==0,'actual SDK eight-byte alignment prefix')
                            native_pointer=allocated-alignment_offset
                            end,previous,status,owner=struct.unpack('<4I',m.mem_read(native_pointer-16,16))
                            require(status==0 and owner==PSMEM and end>=allocated+requested,
                                'SDK/native allocation retains original PSMEM ownership and complete requested payload')
                            native_extent=end-native_pointer
                            payload=bytes([0x67])*requested;m.mem_write(allocated,payload)
                            require(bytes(m.mem_read(allocated,requested))==payload,'requested allocation payload')
                            call(m,errors,symbols['free']if sdk_api else FREE,allocated)
                        require(pools(m)==before,'success/free or failed malloc preserves every native pool extent')
                        for pointer,pattern in held:
                            require(bytes(m.mem_read(pointer,len(pattern)))==pattern,'live Python-sized backing payload preserved')
                        for pointer,_ in reversed(held):call(m,errors,FREE,pointer)
                        require(pools(m)==initial,'backing destruction restores all original native pools')
                        cases.append(dict(policy=policy,backing_count=backing_count,
                            backing_bytes=[len(pattern)for _,pattern in held],api=api,requested_bytes=requested,
                            success=bool(allocated),returned_pointer=allocated,native_pointer=native_pointer,
                            SDK_alignment_prefix_bytes=alignment_offset,native_extent_bytes=native_extent,
                            owner_descriptor=owner,PSMEM_before=before['PSMEM'],
                            every_original_pool_restored=True,live_backing_payloads_preserved=True))
        require(not invalid and inputs==[pin(x['path'])for x in inputs],'no invalid access; unchanged exact inputs')
        comparisons=[]
        for api in ('native-libc','actual-SDK-libsyscalls'):
            pair=[next(c for c in cases if c['policy']==policy and c['backing_count']==2 and
                c['api']==api and c['requested_bytes']==614400)for policy in ('native','best-fit-hint')]
            require(not pair[0]['success'] and pair[1]['success'],'600KiB allocation realizes measured placement gain')
            comparisons.append(dict(api=api,request_bytes=614400,native_success=False,placement_success=True))
        result=dict(schema='si34-python-placement-SDK-allocation-component/1',passed=True,inputs=inputs,
            tool=pin(__file__),snapshot_layout=layout,cases=cases,comparisons=comparisons,
            native_pool_count=len(initial),SDK_SVC_test_dispatch={'5':MALLOC,'6':FREE},
            actual_SDK_malloc_free_ARM_executed=True,original_native_services_executed=True,
            baseline_font_small_pool_strategy_preserved=True,SDK_syscalls_executed=svc_calls,
            executed_instruction_addresses=sorted(executed),invalid_accesses=invalid,
            states_are_explicit_backing_allocations_not_UI_lifecycle=True,
            SDK_release_verified=build['sdk_release_verified'],Ndless_installed=False,
            ordinary_UI_qualified=False,live_task_contention_tested=False,
            new_native_memory_reclaimed_bytes=0,original_inputs_unchanged=True,physical_hardware=False)
        (a.output/'RESULT.json').write_text(json.dumps(result,indent=2)+'\n')
        print(json.dumps(dict(passed=True,cases=len(cases),native_pools=len(initial),comparisons=comparisons)))
    except Exception as e:
        (a.output/'FAILED.json').write_text(json.dumps(dict(error=str(e),cases=cases,invalid=invalid),indent=2)+'\n')
        raise


if __name__=='__main__':main()
