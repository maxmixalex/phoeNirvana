#!/usr/bin/env python3
"""Collect comparable raw observations, without turning a time window into latency.

The caller names the actually observed phase. A Launcher build attached to a
stock USB run does not mean its derived OS was running. Native-pool observations
are endpoint values, and NAND counts are model operations over the whole run.
"""
import argparse,collections,gzip,hashlib,json
from pathlib import Path

def pin(p):
    p=Path(p).resolve(strict=True);data=p.read_bytes()
    return dict(path=str(p),bytes=len(data),sha256=hashlib.sha256(data).hexdigest())

def checked(row):
    assert pin(row['path'])==row,'changed input: '+row['path']
    return Path(row['path'])

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--case',required=True)
    p.add_argument('--phase',choices=['stock-USB','derived-Home','derived-Python','derived-save','derived-return'],required=True)
    for name in ['run','output']:p.add_argument('--'+name,type=Path,required=True)
    for name in ['pools','boot']:p.add_argument('--'+name,type=Path)
    a=p.parse_args();before=pin(a.run);r=json.loads(a.run.read_text())
    assert r['schema']=='si34-live-launcher-model-result/2'
    assert r['model_segment_accepted'] and r['source_inputs_unchanged'] and r['NAND_audit_complete'] and r['NAND_intent_commit_order_valid']
    assert not r['guest_registers_or_PC_changed'] and not r['physical_hardware']
    plan=json.loads(checked(r['plan']).read_text());build=json.loads(checked(plan['build']).read_text())
    runtime=json.loads(checked(build['runtime']).read_text());summary=r['summary']
    model_host_ns=summary['host_elapsed_ns']
    assert type(model_host_ns)is int and model_host_ns>=0,'explicit model host timer required'
    audit=a.run.parent/'nand.jsonl.gz';audit_pin=pin(audit);counts=collections.Counter();operations=collections.Counter();program_bytes=changed=changed_main=changed_oob=erase_bytes=0
    with gzip.open(audit,'rt')as stream:
        for line in stream:
            row=json.loads(line);kind=row['kind'];counts[kind]+=1
            if kind=='mutation-intent':
                op=row['operation'];operations[op]+=1
                assert op in ('program','erase'),'unknown physical-model operation'
                if op=='program':
                    program_bytes+=row['bytes'];changed+=row['predicted_changed_bytes']
                    changed_main+=row['predicted_main_changed'];changed_oob+=row['predicted_oob_changed']
                else:erase_bytes+=row['bytes']
    assert counts['mutation-intent']==r['NAND_mutation_intents']==counts['mutation-committed']==r['NAND_commits']
    result=dict(schema='si34-bounded-run-metrics/2',case=a.case,phase=a.phase,run=before,plan=r['plan'],build=plan['build'],runtime=build['runtime'],
        model=plan['inputs']['model'],paired_state=r['paired_state'],guest_observation_window_ns=summary['guest_elapsed_ns'],
        guest_instructions=summary['instructions'],host_model_wall_seconds=model_host_ns/1000000000,
        host_model_elapsed_ns=model_host_ns,host_executor_wall_seconds=r['elapsed_seconds'],
        host_time_sources=dict(model='RESULT.summary.host_elapsed_ns',executor='RESULT.elapsed_seconds',
            validation_before_or_after_the_model_is_not_model_execution_time=True,
            outer_prepare_and_repeated_admission_time_not_aggregated=True),
        host_peak_RSS_KiB=r['peak_RSS_KiB'],
        compressed_payload=build['paired_payload'],runtime_image=runtime['model_image'],
        storage_geometry={k:runtime.get(k)for k in ('sectors','sector_bytes','outer_sectors','transaction_protocol')},
        USB_actions=summary['usb_actions'],NAND_audit=audit_pin,
        NAND=dict(committed_operations=r['NAND_commits'],operation_counts=dict(operations),program_raw_bytes_including_OOB=program_bytes,
            program_changed_raw_bytes=changed,program_changed_main_bytes=changed_main,program_changed_OOB_bytes=changed_oob,erase_raw_bytes=erase_bytes,
            whole_segment_background_work_included=True,physical_wear_or_timing_equivalence=False),
        derived_OS_running_inferred_from_Launcher_build=False,observation_window_is_operation_latency=False,
        host_RSS_is_guest_RAM=False,runtime_file_size_is_resident_RAM=False,
        hardware_performance_qualified=False,whole_system_acceptance=False,new_guest_execution=False)
    if a.pools:
        pools=json.loads(a.pools.read_text());assert pools['passed'] and pools['original_model_segment_accepted']
        assert before in pools['inputs'] and plan['build'] in pools['inputs'] and build['runtime'] in pools['inputs']
        assert r['paired_state']['snapshot'] in pools['inputs']
        result['native_memory']=dict(report=pin(a.pools),endpoint_only=True,pool_count=pools['observed_native_pool_count'],
            dynamic_malloc_free_bytes=pools['dynamic_malloc_free_payload'],largest_contiguous_malloc_bytes=pools['dynamic_malloc_largest_free_payload'],
            resident_bytes_verified=pools['resident_bytes'],private_PTEs_verified=pools['actual_private_PTEs_verified'],
            pools=[dict(name=x['descriptor']['name'],capacity=x['descriptor']['bytes'],free=x['validated_total_free_payload'],largest=x['validated_largest_free_payload'])for x in pools['pools']],
            font=pools['font_page_allocator'])
    if a.boot:
        boot=json.loads(a.boot.read_text());assert boot['run']==before and boot['build']==plan['build']
        result['boot_recovery']=dict(report=pin(a.boot),scan_completed_and_lease_released=boot['startup_scan_completed_and_lease_released'],
            filesystem_ready=boot['filesystem_ready_at_endpoint'],walk=boot['receipt']['walk'])
    assert pin(a.run)==before and pin(audit)==audit_pin,'input changed'
    result['collector']=pin(__file__)
    with a.output.open('x')as f:f.write(json.dumps(result,indent=2)+'\n')
    print(json.dumps(dict(output=pin(a.output),NAND=result['NAND'])))

if __name__=='__main__':main()
