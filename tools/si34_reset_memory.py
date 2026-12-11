#!/usr/bin/env python3
"""Measure native CM32 pools and the active resident reservation from a real endpoint.

This consumes the accepted SI3 run's pinned PN0106 snapshot and compares its
active reservation to the actual resident RAM dump. No blank-canary proof is
reused and no guest executes here.
"""
import argparse,collections,hashlib,json,struct
from pathlib import Path
from verify_si2_runtime_state import Snapshot,observe_pools,pin,same_pin
from si3_memory_layout import layout,FIXED_TABLE,FIRST_FREE,LITERAL,BASE
from si3_runtime_evidence import STATS
def require(x,s):
 if not x:raise ValueError(s)
def storage_backend_identity(result,runtime):
 """Classify an already hash-bound run; reject missing/conflicting identities."""
 backend=result.get('backend',{});checks=result.get('resident_checks',{})
 require(result.get('model_segment_accepted') is True and checks.get('passed') is True,'unaccepted backend evidence')
 require(backend.get('cpu_instances')==runtime.get('cpu_instances')==1,'unknown backend CPU count')
 require(all(backend.get(k) is False for k in ('host_file_service','host_heap_service','host_lock_service')),
  'unknown backend service identity')
 schema=result.get('schema')
 if schema=='si34-physical-resident-system-run/1':
  require(runtime.get('physical_backend') is True and runtime.get('no_physical_storage_backend') is False,
   'physical runtime identity conflicts')
  require(result.get('physical_backend_verified') is True and checks.get('physical_storage_backend') is True,
   'physical run identity conflicts')
  require(backend.get('host_storage_RPC') is False and backend.get('original_ARM_FlashFX_NTM') is True and
   backend.get('lower_media')=='calculator NAND controller model','unknown physical backend')
  media=result.get('physical_media',{})
  require(media.get('passed') is True and checks.get('physical_media_proof')==media,'missing/conflicting physical media proof')
  counts=[media.get(k) for k in ('mutation_owners','mutation_intents','mutation_completions')]
  require(all(type(n) is int and n>=0 for n in counts) and len(set(counts))==1,'physical mutation proof differs')
  physical=True;name='original-arm-physical-nand-model'
 elif schema=='si3-resident-os-model-run/1':
  require(runtime.get('no_physical_storage_backend') is True and runtime.get('physical_backend',False) is False,
   'logical runtime identity conflicts')
  require(checks.get('physical_storage_backend') is False and result.get('physical_backend_verified') in (None,False),
   'logical run identity conflicts')
  require(backend.get('physical_ffx_ntm') is False and backend.get('lower_media')=='host logical-sector model' and
   backend.get('original_ARM_FlashFX_NTM',False) is False,'unknown logical backend')
  physical=False;name='host-logical-sector-model'
 else:raise ValueError('unknown run backend schema')
 return {'name':name,'physical_storage_backend':physical,'source_run_schema':schema,
  'source_runtime_physical_backend':runtime.get('physical_backend'),
  'source_runtime_no_physical_storage_backend':runtime['no_physical_storage_backend'],
  'source_backend':backend,'source_resident_check':checks['physical_storage_backend'],
  'scope':'classification of bound accepted model evidence; no additional execution or acceptance',
  'physical_hardware_execution':False,'complete_system_acceptance_asserted':False}
class RAM:
 def __init__(self,data):self.data=data
 def physical(self,address,size):
  require(BASE<=address<address+size<=BASE+len(self.data),'outside CM32 SDRAM')
  return self.data[address-BASE:address-BASE+size]
 def u32(self,address):return struct.unpack('<I',self.physical(address,4))[0]
def free_list(ram,pool):
 c=struct.unpack('<17I',bytes.fromhex(pool['raw_hex']))
 owner,base,size,head=int(pool['address'],16),c[8],c[9],c[13];nodes={};pointer=head
 for _ in range(65536):
  require(pointer not in nodes and pointer%4==0 and base<=pointer<=base+size-24,'invalid free-list node')
  w=struct.unpack('<6I',ram.physical(pointer,24))
  require(w[3]==owner and w[2] in (0,1),'free-list owner/status')
  payload=w[0]-pointer-16 if w[2] else 0
  require(payload>=0 and (not w[2] or w[0]<=base+size),'free-list extent')
  nodes[pointer]=(w[4],w[5],payload);pointer=w[4]
  if pointer==head:break
 else:raise ValueError('free-list bound exceeded')
 for address,(nxt,prev,payload) in nodes.items():
  require(nxt in nodes and prev in nodes and nodes[nxt][1]==address and nodes[prev][0]==address,'free-list reciprocal link')
 total=sum(x[2] for x in nodes.values());require(total==c[11],'free-list sum differs')
 return {'name':pool['name'],'nodes':len(nodes),'free_blocks':sum(x[2]>0 for x in nodes.values()),
  'total_free_payload_bytes':total,'largest_free_payload_bytes':max(x[2] for x in nodes.values()),
  'scope':'endpoint traversal, not an OS allocation experiment'}
def main():
 ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--run',type=Path,required=True);ap.add_argument('--output',type=Path,required=True)
 a=ap.parse_args();run=a.run.resolve(strict=True);result=json.loads((run/'result.json').read_text())
 require(result.get('model_segment_accepted') is True,'rejected run')
 invocation=json.loads((run/'invocation.json').read_text());require(same_pin(pin(run/'invocation.json'),result['invocation']),'invocation changed')
 role=invocation['input_roles']['runtime'];runtime_path=Path(role['path']);require(same_pin(pin(runtime_path),role),'runtime changed')
 runtime=json.loads(runtime_path.read_text());require(runtime['schema']=='si3-native-resident-runtime/1','unexpected runtime')
 model=invocation['input_roles']['binary'];require(same_pin(pin(model['path']),model),'model changed')
 backend=storage_backend_identity(result,runtime)
 summary=json.loads((run/'summary.json').read_text());require(summary==result['summary'] and summary['ram_mib']==32,'summary differs')
 actual={}
 for n in ['final.snp','module.ram.bin','resident.ram.bin']:
  actual[n]=pin(run/n);expected=next(x for x in result['artifacts'] if Path(x['path']).name==n)
  require(same_pin(actual[n],expected),'run output changed: '+n)
 snap=Snapshot(run/'final.snp',{'nand':4232,'arm':204,'cpu_events':4})
 chunks=[snap.physical(BASE+off,65536) for off in range(0,32*1024*1024,65536)]
 raw=b''.join(chunks);del chunks;snap.finish();ram=RAM(raw)
 first=ram.u32(LITERAL);require(first==runtime['reserved_end'] and runtime['reserved_start']==FIRST_FREE,'reservation boundary mismatch')
 expected=layout(first);pools=observe_pools(ram)
 for p in expected['dynamic_pools']:
  found=next(x for x in pools['pools'] if x['name']==p['name'])
  require((found['start'],found['bytes'])==(p['start'],p['bytes']),'dynamic pool derivation differs')
 fixed=[]
 for i,p in enumerate(expected['fixed_partition_pools']):
  address=FIXED_TABLE+i*0x58 if i<5 else 0x1148263c
  data=ram.physical(address,88);w=struct.unpack('<22I',data);name=data[16:24].split(b'\0')[0].decode('ascii')
  require((w[3],name,w[6],w[7],w[8])==(0x50415254,p['name'],int(p['start'],16),p['bytes'],p['partition_bytes']),'PART metadata differs')
  if i<5:require(w[18:22]==(int(p['start'],16),int(p['end'],16),p['bytes'],p['partition_bytes']),'fixed pool limits differ')
  fixed.append(dict(p,native_descriptor_address=hex(address),endpoint_available_partitions=w[9],endpoint_allocated_partitions=w[10]))
 start,end=runtime['reserved_start'],runtime['reserved_end']
 resident=ram.physical(start,end-start)
 require(resident==(run/'resident.ram.bin').read_bytes(),'snapshot/private RAM dump differ')
 require(ram.physical(0x11538000,0x4000)==(run/'module.ram.bin').read_bytes(),'snapshot/shared RAM dump differ')
 def translate(va):
  first=ram.u32((runtime['private_ttbr']&~0x3fff)+((va>>20)*4))
  require(first&3==1,'expected private coarse page table')
  second=ram.u32((first&~0x3ff)+(((va>>12)&255)*4))
  require(second&3==2,'expected private small page')
  return (second&~4095)|(va&4095)
 mapped=0;page_kinds=collections.Counter()
 for p in runtime['physical_pages']:
  require(start<=p['pa']<p['pa']+4096<=end,'private page outside physical reserve')
  if p.get('mapped'):
   require(translate(p['va'])==p['pa'],'actual private PTE differs from metadata');mapped+=1
  page_kinds[p['kind']]+=p['bytes']
 stats_va=runtime['service_symbols']['pnr_stats'];stats=struct.unpack('<20I',ram.physical(translate(stats_va),80));stats=dict(zip(STATS,stats))
 require(stats==result['resident_checks']['service'],'snapshot service counters differ')
 tail=runtime['tail_canary'];tail_bytes=ram.physical(tail['address'],tail['bytes'])
 changed=sum(b!=tail['value'] for b in tail_bytes);require(changed==0,'active resident tail changed')
 require(stats['calls']>0 and stats['initialized']==stats['mounted']==1,'resident did not execute')
 fl=[free_list(ram,p) for p in pools['pools']]
 budget={'original_OS_before_gateway':0x1538000,'shared_gateway':0x4000,'resident_reservation':end-start,
  'fixed_native_partitions':sum(x['bytes'] for x in fixed),
  'native_SYS':0x180000,'native_FS':0xc0000,'native_PS':0x11ef0000-(end+0xb0000+0x240000),
  'native_nocache':0x100000,'unclassified_not_free':0x10000}
 require(sum(budget.values())==32*1024*1024,'budget does not close')
 report={'schema':'si34-active-resident-CM32-memory/1','run_result':pin(run/'result.json'),'invocation':pin(run/'invocation.json'),
  'runtime':pin(runtime_path),'summary':pin(run/'summary.json'),'artifacts':actual,
  'snapshot_layout':snap.layout,'native_first_free':hex(first),'fixed_partition_pools':fixed,'native_dynamic_pools':pools,
  'endpoint_free_lists':fl,'capacity_accounting_bytes':budget,'capacity_accounting_sum':sum(budget.values()),
  'resident':{'physical_start':hex(start),'physical_end':hex(end),'reservation_bytes':end-start,
   'capsule_bytes':runtime['capsule_bytes'],'table_bytes':runtime['table_bytes'],'used_resident_bytes':runtime['used_resident_bytes'],
   'unused_tail_canary_bytes':tail['bytes'],'tail_canary_value':tail['value'],'tail_changed_bytes':changed,
   'active_service_executed':True,'stats_from_actual_snapshot_page_table_walk':stats,
   'actual_mapped_pages_verified':mapped,'physical_page_bytes_by_kind':dict(page_kinds),
   'private_snapshot_and_dump_equal':True,'shared_snapshot_and_dump_equal':True,
   'heap_capacity_bytes':768*1024,'heap_capacity_minus_live_counter':768*1024-stats['heap_live']},
  'unclassified_bytes_treated_as_free':0,'guest_capacity_bytes':32*1024*1024,'blank_reservation_canary_inherited':False,
  'native_allocator_peak_measured':False,'resident_peak_is_instrumented_counter':True,
  'complete_static_resident_closure':runtime['complete_static_closure'],
  'physical_storage_backend':backend['physical_storage_backend'],'storage_backend_identity':backend,'source_model':model,
  'tool':pin(__file__)}
 a.output.parent.mkdir(parents=True,exist_ok=True)
 with a.output.open('x') as f:json.dump(report,f,indent=2);f.write('\n')
 print(json.dumps({'output':str(a.output),'native_free':fl,'resident':report['resident']},indent=2))
if __name__=='__main__':main()

