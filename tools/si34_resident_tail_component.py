#!/usr/bin/env python3
"""Execute native initial-pool APIs for compiled1792/1648KiB resident layouts.

Fresh initial image, synthetic caller/stack. Executes the real first-free load,
the original fixed-pool geometry prefix, and original PMC/DMC create/allocate/
free. It stops before hardware discovery and is not a complete OS boot.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct

from si34_memory_fontbanks import BASE,RAW_SHA,pin,require
from si34_memory_pressure import pool_list
from si3_memory_layout import layout,FIXED_TABLE
from si34_resident_tail_layout import RESERVE,verify_runtime_tail

STACK,STOP=0x24000000,0x25000000
CREATE,PMC_CREATE,ALLOCATE,FREE=0x103a92b8,0x103a5b74,0x103a9404,0x104210e8
PSMEM=0x11482568


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('raw','parent-runtime','parent-image','runtime','image','output'):
        p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args();inputs=[pin(getattr(a,n))for n in ('raw','parent_runtime','parent_image','runtime','image')]
    require(pin(a.raw)['sha256']==RAW_SHA,'exact original raw')
    raw=a.raw.read_bytes();runtime=json.loads(a.runtime.read_text());candidate=a.image.read_bytes()
    parent=json.loads(a.parent_runtime.read_text());original=a.parent_image.read_bytes()
    verify_runtime_tail(runtime,candidate)
    for r,b in ((runtime,candidate),(parent,original)):
        require(r['model_image']['sha256']==hashlib.sha256(b).hexdigest() and
            r['model_image']['bytes']==len(b),'compiled image identity')
    require(parent['resident_reservation_kib']==1792 and runtime['resident_reservation_kib']==1648,
        'exact layout comparison')
    a.output.mkdir(parents=True,exist_ok=False)
    import unicorn as un
    from unicorn import arm_const as ar
    records=[];invalid=[];hits=set()
    regs=[getattr(ar,'UC_ARM_REG_R'+str(i))for i in range(12)]

    class View:
        def __init__(self,m):self.m=m
        def physical(self,p,n):return bytes(self.m.mem_read(p,n))

    def inspect(m):
        b=bytes(m.mem_read(PSMEM,68));v=struct.unpack('<17I',b)
        row=pool_list(View(m),dict(address=hex(PSMEM),name='PSMEM',start=hex(v[8]),bytes=v[9],raw_hex=b.hex()))
        require(row['free_list_consistent'],'native free ring/physical ownership')
        return dict(start=v[8],bytes=v[9],free=row['validated_total_free_payload'],largest=row['validated_largest_free_payload'],
            nodes=sorted((n['address'],n['end'],n['status'],n['payload_bytes'])for n in row['nodes']))

    def machine(image,end):
        m=un.Uc(un.UC_ARCH_ARM,un.UC_MODE_ARM);m.ctl_set_cpu_model(ar.UC_CPU_ARM_926)
        m.mem_map(BASE,32<<20);m.mem_write(BASE,image);m.mem_map(STACK,65536);m.mem_map(STOP,4096)
        errors=[]
        def code(u,pc,size,_):
            if pc in (0x103a3704,0x1042c340,0x1042c090,0x1042a014) or \
                not BASE<=pc<pc+size<=BASE+len(raw) or bytes(u.mem_read(pc,size))!=raw[pc-BASE:pc-BASE+size]:
                errors.append(hex(pc));u.emu_stop();return
            hits.add(pc)
        def bad(u,access,address,size,value,_):
            invalid.append(dict(pc=u.reg_read(ar.UC_ARM_REG_PC),address=address,bytes=size));return False
        m.hook_add(un.UC_HOOK_CODE,code);m.hook_add(un.UC_HOOK_MEM_INVALID,bad)
        require(struct.unpack('<I',m.mem_read(0x1149a060,4))[0]==0 and
            struct.unpack('<I',m.mem_read(0x11486a5c,4))[0]==0,'actual initial image has no current task or registered DMC pool')
        m.reg_write(ar.UC_ARM_REG_SP,STACK+0xff00);m.reg_write(ar.UC_ARM_REG_CPSR,0x13)
        m.emu_start(0x1042af38,0x1042af3c,count=1)
        require(not errors and m.reg_read(ar.UC_ARM_REG_R0)==end,'real first-free load feeds new end')
        # Execute the original prefix which computes five fixed-partition spans.
        m.emu_start(0x101b7718,0x101b777c,count=100)
        require(not errors and m.reg_read(ar.UC_ARM_REG_PC)==0x101b777c,'original geometry prefix boundary')
        expected=layout(end)
        for i,row in enumerate(expected['fixed_partition_pools'][:5]):
            values=struct.unpack('<2I',m.mem_read(FIXED_TABLE+i*88+72,8))
            require(values==(int(row['start'],16),int(row['end'],16)),'native prefix computes actual fixed geometry')
        return m,errors,expected

    def call(m,errors,entry,*args):
        sp=STACK+0xff00;m.reg_write(ar.UC_ARM_REG_CPSR,0x13);m.reg_write(ar.UC_ARM_REG_SP,sp);m.reg_write(ar.UC_ARM_REG_LR,STOP)
        for r,v in zip(regs[4:],range(0xacc00004,0xacc0000c)):m.reg_write(r,v)
        for i,v in enumerate(args):
            if i<4:m.reg_write(regs[i],v)
            else:m.mem_write(sp+4*(i-4),struct.pack('<I',v))
        m.emu_start(entry,STOP,count=5000000,timeout=10000000)
        require(not errors and m.reg_read(ar.UC_ARM_REG_PC)==STOP and m.reg_read(ar.UC_ARM_REG_SP)==sp and
            m.reg_read(ar.UC_ARM_REG_CPSR)&0xff==0x13 and
            [m.reg_read(r)for r in regs[4:]]==list(range(0xacc00004,0xacc0000c)),'native API identity/return/ABI')
        return m.reg_read(regs[0])

    try:
        baseline_free=None
        for metadata,image in ((parent,original),(runtime,candidate)):
            end=metadata['reserved_end'];m,errors,expected=machine(image,end);fixed=[]
            for i,row in enumerate(expected['fixed_partition_pools']):
                descriptor=FIXED_TABLE+i*88 if i<5 else 0x1148263c
                name=STACK+0xe100;m.mem_write(name,row['name'].encode().ljust(8,b'\0'))
                require(call(m,errors,PMC_CREATE,descriptor,name,int(row['start'],16),row['bytes'],row['partition_bytes'],6)==0,
                    'original fixed-partition creation')
                values=struct.unpack('<22I',m.mem_read(descriptor,88))
                require(values[3]==0x50415254 and values[6:9]==(int(row['start'],16),row['bytes'],row['partition_bytes']) and
                    values[9]==row['bytes']//(row['partition_bytes']+8) and values[10]==0,'real original fixed pool geometry/count')
                fixed.append(dict(name=row['name'],descriptor=descriptor,start=values[6],bytes=values[7],available=values[9]))
            for descriptor,row in zip((0x114825f0,0x114825ac,PSMEM),expected['dynamic_pools'][:3]):
                name=STACK+0xe100;m.mem_write(name,row['name'].encode().ljust(8,b'\0'))
                require(call(m,errors,CREATE,descriptor,name,int(row['start'],16),row['bytes'],50,6)==0,
                    'original DMC creates actual new native pool ownership')
            before=inspect(m)
            if baseline_free is None:baseline_free=before['free']
            pointers=[]
            for size in (1048576,524288,262144):
                out=STACK+0xe000;require(call(m,errors,ALLOCATE,PSMEM,out,size,0)==0,'real native backing allocation')
                pointer=struct.unpack('<I',m.mem_read(out,4))[0];pattern=bytes([0x5b])*size;m.mem_write(pointer,pattern)
                pointers.append((pointer,pattern))
            for pointer,pattern in reversed(pointers):
                require(bytes(m.mem_read(pointer,len(pattern)))==pattern,'live native payload intact')
                call(m,errors,FREE,pointer)
            require(inspect(m)==before,'native free restores full original new-pool extent')
            request=baseline_free+4;out=STACK+0xe000;status=call(m,errors,ALLOCATE,PSMEM,out,request,0)
            pointer=struct.unpack('<I',m.mem_read(out,4))[0]
            if metadata['resident_reservation_kib']==1792:require(status==0xffffffe0 and pointer==0,'baseline true contiguous limit')
            else:
                require(status==0 and pointer and before['free']-baseline_free==147456,'actual larger native contiguous allocation')
                pattern=bytes([0x93])*request;m.mem_write(pointer,pattern)
                require(bytes(m.mem_read(pointer,request))==pattern,'whole expanded allocation readable/writable')
                call(m,errors,FREE,pointer)
            require(inspect(m)==before,'capacity boundary allocation/free restores native ownership')
            require(bytes(m.mem_read(RESERVE,end-RESERVE))==image[RESERVE-BASE:end-BASE],
                'all compiled resident/table/module/guard bytes remain intact')
            records.append(dict(resident_kib=metadata['resident_reservation_kib'],first_free=end,fixed_pools=fixed,
                PSMEM=before,boundary_request_bytes=request,boundary_success=status==0,
                all_resident_bytes_preserved=True,original_native_pool_creation_and_free=True))
        require(not invalid and inputs==[pin(x['path'])for x in inputs],'unchanged inputs and no invalid access')
        result=dict(schema='si34-resident-tail-native-component/1',passed=True,inputs=inputs,tool=pin(__file__),
            cases=records,actual_PSMEM_contiguous_capacity_gain_bytes=records[1]['PSMEM']['free']-records[0]['PSMEM']['free'],
            executed_original_instructions=sorted(hits),invalid_accesses=invalid,
            first_free_load_executed=True,original_fixed_geometry_prefix_executed=True,
            original_PMC_DMC_creation_allocation_free_executed=True,allocator_services_replaced=0,
            hardware_discovery_and_full_boot_executed=False,native_pool_API_arguments_from_checked_CM32_layout=True,
            ordinary_UI_qualified=False,production_reclaimed_bytes=0,live_heap_resized=False,source_inputs_unchanged=True)
        (a.output/'RESULT.json').write_text(json.dumps(result,indent=2)+'\n')
        print(json.dumps(dict(passed=True,actual_component_capacity_gain_bytes=result['actual_PSMEM_contiguous_capacity_gain_bytes'])))
    except Exception as e:
        (a.output/'FAILED.json').write_text(json.dumps(dict(error=str(e),cases=records,invalid=invalid),indent=2)+'\n')
        raise


if __name__=='__main__':main()
