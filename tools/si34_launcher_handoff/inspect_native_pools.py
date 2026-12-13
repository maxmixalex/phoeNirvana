#!/usr/bin/env python3
"""Read native pool chains and actual private PTEs after ordinary launch/UI."""
import argparse
import json
from pathlib import Path
import struct
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from si34_launcher_manifest import check,read_json,pinned,file_pin
from verify_si2_runtime_state import observe_pools
from si34_memory_pressure import pool_list
from si34_reset_memory import RAM
from si3_memory_layout import layout,FIXED_TABLE,LITERAL,FIRST_FREE
from read_stock_vfs import read_ram


def font_allocator(runtime, ram):
    rows=[r for r in runtime.get('native_modules',[]) if r['id']=='native-font-pages-cm24-v1']
    if not rows:return [],None
    check(len(rows)==1,'multiple font page allocators')
    from si34_font_pages_runtime import load
    row=rows[0];module=load(pinned(row['manifest'],1024*1024))
    check(row['binary']==module['binary'] and row['symbols']==module['symbols'] and
          row['pool_registration_enabled']==module['pool_registration_enabled'],
          'font allocator runtime/module binding differs')
    plan=read_json(pinned(module['plan'],1024*1024))
    check(len(plan['fonts'])==74 and all(x['bytes']>=4096 for x in plan['fonts']), 'font pool plan differs')
    stats=struct.unpack('<32I',ram.physical(module['symbols']['pnv_stats'],128))
    mutable=['pnv_stats','pnv_tags']
    if module.get('boot_frame_pool'):mutable+=['pnv_boot_control','pnv_boot_pool']
    end=min(module['symbols'][name] for name in mutable);base=module['module_start']
    binary=pinned(module['binary'],16384).read_bytes()
    check(ram.physical(base,end-base)==binary[:end-base], 'running font code/directory differs')
    check(stats[2]==0,'font page decoder reported an error')
    if module['pool_registration_enabled']:
        check(stats[4]==74 and stats[8]==2 and stats[9]==0,'font pools not fully registered')
        extra=[dict(address=hex(plan['controls_address']+68*i),name='PNV%04d'%i,
                    start=hex(x['start']),bytes=x['bytes']) for i,x in enumerate(plan['fonts'])]
        check(sum(x['bytes']-40 for x in extra)==module['conditional_native_free_payload'],'payload differs')
    else:
        check(stats[4]==stats[8]==stats[9]==0,'observation-only module created pools');extra=[]
    boot=None
    if module.get('boot_frame_pool'):
        binding=module['boot_frame_pool']
        check(row.get('boot_frame_pool')==binding,'boot-frame runtime binding differs')
        phase,creates,status,allocations=struct.unpack('<4I',ram.physical(module['symbols']['pnv_boot_pool'],16))
        check((phase==0 and creates==status==allocations==0) or
              (phase==2 and creates==1 and status==0) or
              (phase==3 and creates==1 and status!=0 and allocations==0),
              'boot-frame allocator is in progress or has an inconsistent receipt')
        if phase==2:
            extra.append(dict(address=hex(module['symbols']['pnv_boot_control']),name='PNBOOT',
                start=hex(binding['address']),bytes=binding['bytes']))
        boot=dict(binding=binding,phase=phase,create_calls=creates,create_status=status,
            allocation_successes=allocations,registered=phase==2,
            initial_registered_payload=binding['conditional_native_free_payload'] if phase==2 else 0)
    result=dict(module=row['manifest'],enabled=module['pool_registration_enabled'],
        native_code_and_directory_equal=True,cache_hits=stats[0],cache_misses=stats[1],
        decoder_errors=stats[2],ordinary_bitmap_reads=stats[3],registered_pools=stats[4],
        supplemental_native_allocation_successes=stats[5],original_pool_allocation_successes=stats[6],
        allocation_other_errors=stats[7],initialization_state=stats[8],initialization_status=stats[9],
        initial_registered_payload=sum(x['bytes']-40 for x in extra),
        actual_supplemental_allocation_observed=stats[5]>0,endpoint_only=True,
        full_application_regression_qualified=False)
    if boot is not None:result['boot_frame_allocator']=boot
    return extra,result


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--run',type=Path,required=True);p.add_argument('--build',type=Path,required=True)
    p.add_argument('--output',type=Path,required=True);a=p.parse_args()
    result=read_json(a.run);build=read_json(a.build)
    check(result['clean_model_segment'] is True and result['returncode']==0 and result['paired_state'],
        'requires completed clean CPU state and actual media pairing')
    plan=read_json(pinned(result['plan'],1024*1024));check(plan['build']==file_pin(a.build),'build binding')
    runtime_path=pinned(build['runtime'],1024*1024);runtime=read_json(runtime_path)
    snapshot=pinned(result['paired_state']['snapshot'],32*1024*1024)
    before=[file_pin(x)for x in (a.run,a.build,runtime_path,snapshot)]
    data,snapshot_layout=read_ram(snapshot,result['summary']);ram=RAM(data)
    first=ram.u32(LITERAL)
    check(first==runtime['reserved_end']and runtime['reserved_start']==FIRST_FREE,'reservation boundary mismatch')
    expected=layout(first);extra,font=font_allocator(runtime,ram)
    observed=observe_pools(ram,max_pools=7+len(extra))
    check(len(observed['pools'])==7+len(extra),'native pool count differs')
    for row in expected['dynamic_pools']:
        matches=[x for x in observed['pools']if x['name']==row['name']]
        check(len(matches)==1 and (matches[0]['start'],matches[0]['bytes'])==(row['start'],row['bytes']),
            'derived native dynamic pool layout differs')
    for row in extra:
        matches=[x for x in observed['pools'] if x['address']==row['address']]
        check(len(matches)==1 and all(matches[0][k]==row[k] for k in row),
              'supplemental native descriptor differs')
        check(not any(row['name'] in x['pools'] for x in observed['overlaps']),
              'supplemental pool overlaps another allocator pool')
    pools=[pool_list(ram,row)for row in observed['pools']]
    dynamic=[x for x in pools if x['descriptor']['name']=='PSMEM' or
             x['descriptor']['address'] in {r['address'] for r in extra}]
    consistent=all(x['free_list_consistent'] for x in pools)
    dynamic_free=sum(x['validated_total_free_payload'] for x in dynamic) if consistent else None
    dynamic_max=max(x['validated_largest_free_payload'] for x in dynamic) if consistent else None
    if font is not None:
        supplemental=[x for x in dynamic if x['descriptor']['name']!='PSMEM']
        font['observed_free_payload']=sum(x['validated_total_free_payload'] for x in supplemental) if consistent else None
        font['observed_largest_free_payload']=max([x['validated_largest_free_payload'] for x in supplemental] or [0]) if consistent else None
    fixed=[]
    for index,row in enumerate(expected['fixed_partition_pools']):
        address=FIXED_TABLE+index*0x58 if index<5 else 0x1148263c
        raw=ram.physical(address,88);words=struct.unpack('<22I',raw)
        name=raw[16:24].split(b'\0')[0].decode('ascii')
        check((words[3],name,words[6],words[7],words[8])==
            (0x50415254,row['name'],int(row['start'],16),row['bytes'],row['partition_bytes']),
            'fixed pool descriptor differs')
        fixed.append(dict(row,available_partitions=words[9],allocated_partitions=words[10]))
    def translate(address):
        l1=ram.u32((runtime['private_ttbr']&~0x3fff)+4*(address>>20))
        if l1&3==0:return None
        check(l1&3==1,'RAM private mapping not coarse')
        l2=ram.u32((l1&~0x3ff)+4*((address>>12)&255))
        if l2&3==0:return None
        check(l2&3==2,'RAM private mapping not small page')
        return (l2&~4095)|(address&4095)
    mapped=0
    for row in runtime['physical_pages']:
        if row['mapped']:
            check(translate(row['va'])==row['pa'],'actual private PTE differs');mapped+=1
    guard_absent=translate(0x110fb000)is None
    shared_identity=all(translate(address)==address for address in range(0x11538000,0x1153c000,4096))
    check(before==[file_pin(x)for x in (a.run,a.build,runtime_path,snapshot)],'input changed')
    report=dict(schema='si34-ordinary-native-pools/2',
        passed=consistent and guard_absent and shared_identity,
        inputs=before,snapshot_layout=snapshot_layout,original_model_segment_accepted=result['model_segment_accepted'],
        original_failed_action_not_promoted=True,native_first_free=first,pools=pools,fixed_pools=fixed,
        resident_bytes=runtime['reserved_end']-runtime['reserved_start'],actual_private_PTEs_verified=mapped,
        font_page_allocator=font,observed_native_pool_count=len(pools),
        dynamic_malloc_pool_names=[x['descriptor']['name'] for x in dynamic],
        dynamic_malloc_free_payload=dynamic_free,dynamic_malloc_largest_free_payload=dynamic_max,
        dynamic_malloc_totals_exclude_fixed_partitions_and_overlapping_child_pools=True,
        private_stack_guard_unmapped=guard_absent,shared_gateway_identity_in_private_MMU=shared_identity,
        endpoint_only=True,allocator_peak_or_allocation_failure_trace_available=False,
        sources_unchanged=True,new_guest_execution=False,physical_hardware=False,tool=file_pin(Path(__file__)),
        helpers=[file_pin(Path(__file__).with_name('read_stock_vfs.py')),
            file_pin(Path(__file__).resolve().parents[1]/'si34_memory_pressure.py'),
            file_pin(Path(__file__).resolve().parents[1]/'verify_si2_runtime_state.py'),
            file_pin(Path(__file__).resolve().parents[1]/'si3_memory_layout.py'),
            file_pin(Path(__file__).resolve().parents[1]/'si34_font_pages_runtime.py'),
            file_pin(Path(__file__).resolve().parents[1]/'build_si34_font_pages.py')])
    with a.output.open('x')as stream:stream.write(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(report=file_pin(a.output),passed=report['passed'],private_pages=mapped,
        pools=[(x['descriptor']['name'],x['validated_total_free_payload'],x['validated_largest_free_payload'])for x in pools])))


if __name__=='__main__':main()
