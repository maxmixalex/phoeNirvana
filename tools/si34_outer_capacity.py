#!/usr/bin/env python3
"""Decode exact original REL capacity observations, never infer NAND savings."""
import struct

def decode(data,outer_sectors):
    if len(data)!=64 or type(outer_sectors)is not int or not 0<outer_sectors<=59008:
        raise ValueError('bounded exact capacity record and native outer geometry required')
    rows=[]
    for index in range(2):
        words=list(struct.unpack_from('<8I',data,32*index))
        magic,status,spc,bps,available,total,reserve,finished=words
        if magic!=0x3343504e or status or finished!=1 or reserve!=26:
            raise ValueError('native capacity call did not finish successfully')
        if not (1<=spc<=128 and spc&(spc-1)==0 and bps in (512,1024,2048,4096) and
                spc*bps<=65536 and 0<=available<=total and total>0 and
                total*spc*bps<=outer_sectors*2048):
            raise ValueError('native capacity counters exceed the actual bounded outer geometry')
        rows.append(dict(raw_words=words,sectors_per_cluster=spc,sector_bytes=bps,
            cluster_bytes=spc*bps,reported_total_clusters=total,reported_available_clusters=available,
            reported_total_bytes=total*spc*bps,reported_available_bytes=available*spc*bps,
            reported_unavailable_bytes=(total-available)*spc*bps,native_reserve_clusters=reserve))
    if rows[0]!=rows[1]:raise ValueError('read-only inventory changed mounted capacity counters')
    return dict(schema='si34-original31-mounted-outer-capacity/1',before_inventory=rows[0],
        after_inventory=rows[1],readonly_counts_stable=True,original_API=0x10395410,
        outer_geometry_sectors=outer_sectors,outer_geometry_sector_bytes=2048,
        mounted_original_REL_query=True,fresh_component_mount_not_live_UI_RAM=True,
        native_available_semantics='Original adapter returns max(native free clusters minus26,0). Unavailable includes that reserve; it is not a raw NAND allocated-block count.',
        physical_NAND_capacity_changed=False,physical_NAND_bytes_recovered=0,
        physical_erase_block_allocation_measured=False,user_file_payload_sum_used_as_free_space=False,
        filesystem_metadata_or_reserve_separated=False)

def qualify(observation,report):
    s=report['summary'];counts={row['pc']:row['hits']for row in s['pc_watches']}
    accepted=bool(report['returncode']==0 and s['stop_reason']=='stop-pc' and
        not s['unsupported_accesses'] and all(s['fault_state'][k]==0 for k in ('address','data_status','instruction_status')) and
        report['inventory']['native_complete'] and report['native_geometry']['bounded'] and
        report['source_files_unchanged_during_run'] and report['NAND_input_unchanged'] and
        report['NAND_audit_complete'] and report['NAND_mutation_intents']==0 and
        counts.get(0x10395410)==counts.get(0x10395614)==2)
    return dict(observation,readonly_original_ARM_query_verified=accepted,
        complete_file_manifest_matches_expected=report['inventory']['exact_matches_baseline'],
        hardware_verified=False)
