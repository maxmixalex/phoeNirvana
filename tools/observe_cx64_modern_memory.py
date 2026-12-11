#!/usr/bin/env python3
"""Read an independently accepted CX64 modern endpoint and original stock state.

No emulator or ARM component executes. CX64 serializers, identities and bounds
are explicit; only the size-independent free-chain algorithm is shared with CM.
"""
import argparse
import gzip
import hashlib
import json
from pathlib import Path
import struct
import cx64_cold_evidence as evidence
from verify_cx64_original_baseline import pin,require
from audit_cx64_modern_memory import RANGES,RAW_SHA
from cx64_native_heap_component import View,derive,observe as stock_pools
from si34_memory_pressure import pool_list
BASE,END=0x10000000,0x14000000
FIRST,COUNT,HEAD,FIXED=0x1042ae90,0x11486a5c,0x11486a68,0x1131bbd8

def checked(row):
    require(pin(row['path'])==row,'changed input: '+row['path']);return Path(row['path'])

def load_endpoint(path,schema):
    r=json.loads(path.read_text());require(r['schema']==schema and r['accepted'] and r['clean'] and r['returncode']==0,'accepted independent CX endpoint required')
    require((r['summary']['model'],r['summary']['product'],r['summary']['ram_mib'])==('cx',256,64),'CX non-CAS64 identity required')
    pair=r['paired_state'];snapshot=checked(pair['snapshot']);checked(pair.get('media_base',pair.get('media')))
    with gzip.open(snapshot,'rb')as f:header=f.read(1032)
    memory,layout=evidence.snapshot(snapshot,header[520:].split(b'\0')[0].decode(),header[8:520].split(b'\0')[0].decode(),r['summary'],r['delta'])
    return r,memory,layout

def read_at(path,address,n):
    with Path(path).open('rb')as f:f.seek(address-BASE);data=f.read(n)
    require(len(data)==n,'short canonical range');return data

def translated(memory,address):
    if not memory.control&1:return address
    entry=memory.u32(memory.ttbr+(address>>20)*4);kind=entry&3
    if kind==2:return(entry&0xfff00000)|(address&0xfffff)
    if kind==1:entry=memory.u32((entry&0xfffffc00)+((address>>12)&255)*4)
    elif kind==3:entry=memory.u32((entry&0xfffff000)+((address>>10)&1023)*4)
    else:raise ValueError('unmapped native observation')
    size={1:65536,2:4096,3:1024}.get(entry&3)
    require(size is not None,'unmapped native second level')
    return(entry&~(size-1))|(address&(size-1))

class IdentityView:
    def __init__(self,memory):self.memory=memory
    def physical(self,address,n):
        require(BASE<=address<address+n<=END,'native observation outside CX64')
        result=bytearray()
        while n:
            count=min(n,1024-(address&1023))
            require(translated(self.memory,address)==address,'native pool is not identity mapped')
            result+=self.memory.physical(address,count);address+=count;n-=count
        return bytes(result)
    def u32(self,address):return struct.unpack('<I',self.physical(address,4))[0]

def registry(memory):
    count=memory.u32(COUNT);head=memory.u32(HEAD);require(count==10,'expected original64 ten-pool registry')
    rows=[];seen=set();address=head
    for unused in range(count):
        require(address not in seen and address%4==0 and BASE<=address<END-68,'bounded registry pointer');seen.add(address)
        raw=memory.physical(address,68);w=struct.unpack('<17I',raw)
        require(w[5]==0x44594e41 and w[11]<=w[9] and BASE<=w[8]<w[8]+w[9]<=END,'native DYNA/CX64 bounds')
        rows.append(dict(address=hex(address),previous=hex(w[0]),next=hex(w[1]),name=raw[24:32].split(b'\0')[0].decode(),start=hex(w[8]),bytes=w[9],minimum_allocation=w[10],endpoint_available_bytes=w[11],waiting_tasks=w[15],raw_hex=raw.hex()))
        address=w[1]
    require(address==head and all(row['previous']==rows[i-1]['address']for i,row in enumerate(rows)),'registry reciprocal links/count')
    return rows

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('home','runtime','stock','raw-stock','output'):p.add_argument('--'+n,type=Path,required=True)
    p.add_argument('--endpoint-label',default='modern Home',help='reviewed UI context; allocator checks do not infer application success')
    a=p.parse_args();before=[pin(x)for x in(a.home,a.runtime,a.stock,a.raw_stock)]
    # First inspect the untouched stock endpoint, then release its 64MiB view.
    stock,mem,stock_layout=load_endpoint(a.stock,'cx64-ordinary-sdk-segment/1')
    raw=a.raw_stock.read_bytes();require(hashlib.sha256(raw).hexdigest()==evidence.RAW_SHA,'originalCX3.1 raw changed')
    identity=IdentityView(mem);view=View(identity.physical);config=derive(raw,view);old_pools=stock_pools(view,config)
    old_default=next(x for x in old_pools if x['address']==config['default'])
    old=dict(result=pin(a.stock),snapshot_layout=stock_layout,allocator=config,pools=old_pools,general_allocator=old_default,
        scope='Original3.1 returned endpoint; exact captured state, not the same OS/UI workload as '+a.endpoint_label)
    del identity,view,mem,raw
    home,mem,serialized=load_endpoint(a.home,'cx64-ordinary-runtime-segment/1')
    runtime=json.loads(a.runtime.read_text());require(runtime['schema']=='cx64-original-service-modern-runtime/1'and runtime['target']=='cx','independent CX runtime required')
    launcher=json.loads(checked(home['inputs']['launcher']).read_text());require(launcher['runtime']==pin(a.runtime),'modern Launcher/runtime binding differs')
    image=checked(runtime['model_image']);raw=checked(runtime['pristine6_4']);require(pin(raw)['sha256']==RAW_SHA,'original CAS6.4 changed')
    audit=json.loads(checked(runtime['original_memory_audit']).read_text());require(audit['passed'] and audit['derived_RAM_end']==END and audit['derived_native_usable_end']==0x13ef0000,'CX sizing audit changed')
    first=mem.u32(FIRST);require(first==runtime['reserved_end']==mem.u32(0x113cc0ac),'native first-free literal/initialization/candidate mismatch')
    require(mem.u32(0x113f3400)==64,'actual native RAM size cache differs')
    code=[]
    for name,(lo,hi)in RANGES.items():
        expected=read_at(raw,lo,hi-lo);require(expected==read_at(image,lo,hi-lo)==mem.physical(lo,hi-lo),'original sizing/allocator code changed: '+name)
        require(all(translated(mem,at)==at for at in range(lo&~1023,hi,1024)),'allocator code translation differs')
        code.append(dict(name=name,address=lo,bytes=hi-lo,sha256=hashlib.sha256(expected).hexdigest()))
    # Verify actual resident immutable pages against this candidate's bindings.
    immutable=0
    for row in runtime['mappings']:
        if 'w'not in row['permissions']:
            require(hashlib.sha256(mem.physical(row['pa'],4096)).hexdigest()==row['sha256'],'resident immutable page changed: '+hex(row['va']))
            immutable+=1
    identity=IdentityView(mem);rows=registry(identity);pools=[pool_list(identity,row)for row in rows]
    require(all(x['free_list_consistent']for x in pools),'native free chain mismatch')
    names={x['descriptor']['name']:x for x in pools};require(set(names)=={'SYSMEM','WLANMEM','SDIOMEM','NNMEM','FSMEM','PSMEM','nocache','FBMEM','jUSB00','jUSB01'},'unexpected pool names')
    fixed=[];start=first
    for index in range(6):
        address=FIXED+index*0x58 if index<5 else 0x1148263c
        raw_desc=identity.physical(address,88);w=struct.unpack('<22I',raw_desc);name=raw_desc[16:24].split(b'\0')[0].decode()
        require(w[3]==0x50415254 and w[6]==start and start+w[7]<=END and w[8]>0,'fixed pool metadata/boundary')
        if index<5:
            require(name=='FBSPool'+str(index+1),'fixed pool name differs')
            expected=struct.unpack('<2I',read_at(raw,address+0x50,8))
            require((w[7],w[8])==expected and tuple(w[18:22])==(start,start+w[7],w[7],w[8]),'original fixed allocation template differs')
        else:require(name=='LogPart'and w[7:9]==(0xc0000,0x100),'original largeRAM LogPart differs')
        fixed.append(dict(descriptor=address,name=name,start=start,end=start+w[7],bytes=w[7],partition_bytes=w[8],available_partitions=w[9],allocated_partitions=w[10],previous=w[0],next=w[1]));start+=w[7]
    require(all(x['previous']==fixed[i-1]['descriptor']and x['next']==fixed[(i+1)%len(fixed)]['descriptor']for i,x in enumerate(fixed)),'fixed registry reciprocal links')
    # Actual64 branch has dedicated WLAN/SDIO/NN pools before SYSMEM/FSMEM.
    for name,size in [('WLANMEM',0x100000),('SDIOMEM',0x40000),('NNMEM',0x200000),('SYSMEM',0x200000),('FSMEM',0x180000),('PSMEM',0x13ef0000-start-0x6c0000)]:
        d=names[name]['descriptor'];require(int(d['start'],16)==start and d['bytes']==size,'independent CX64 partition layout differs: '+name);start+=size
    require(start==0x13ef0000,'native usable end differs')
    require(names['nocache']['descriptor']['start']=='0x13f00000'and names['nocache']['descriptor']['bytes']==0x100000,'uncached CX64 end differs')
    general=names['PSMEM'];old_free=old_default['free_payload'];new_free=general['validated_total_free_payload']
    result=dict(schema='cx64-modern-and-stock-native-memory/1',passed=True,inputs=before,observer=pin(__file__),helpers=[pin(evidence.__file__),pin(Path(__file__).parent/'si34_memory_pressure.py'),pin(Path(__file__).parent/'cx64_native_heap_component.py'),pin(Path(__file__).parent/'cx64_public_abi.py'),pin(Path(__file__).parent/'verify_cx64_original_baseline.py'),pin(Path(__file__).parent/'audit_cx64_modern_memory.py')],
        endpoint_context=dict(label=a.endpoint_label,result=pin(a.home),frame=pin(a.home.parent/'final.ppm'),application_success_inferred_by_allocator=False),
        snapshot_layout=serialized,host='CX non-CAS3.1',guest='CAS6.4.0.74',RAM_bytes=END-BASE,first_free=first,native_RAM_cache_MiB=64,original_code=code,immutable_resident_pages_verified=immutable,identity_translation_checked_for_pool_reads=True,MMU_permission_faults_simulated=False,
        fixed_pools=fixed,pools=pools,original_stock=old,general_allocator=dict(name='PSMEM',capacity_bytes=general['descriptor']['bytes'],free_payload_bytes=new_free,largest_free_payload_bytes=general['validated_largest_free_payload']),
        comparison=dict(stock_general_free_bytes=old_free,modern_general_free_bytes=new_free,difference_bytes=new_free-old_free,stock_largest_free_bytes=old_default['largest_free_payload'],modern_largest_free_bytes=general['validated_largest_free_payload'],same_UI_or_workload=False),
        overlap_policy='PSMEM alone is general allocator; USB children and specialized pools are never summed',allocator_request_executed=False,available_extents_are_not_allocation_success=True,guest_execution=False,guest_memory_modified=False,physical_execution=False)
    require(before==[pin(x['path'])for x in before],'observer inputs changed');a.output.write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps(dict(output=pin(a.output),general=result['general_allocator'],comparison=result['comparison'])))
if __name__=='__main__':main()
