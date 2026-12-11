#!/usr/bin/env python3
"""Recompute the exact completed r6 content/capacity evidence; no ARM or writes to inputs.

This is a derived report over pinned, already validated receipts. It does not
replace their frozen admission/worker validators or grant another execution.
"""
import argparse
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EXPECTED = {
    'recovery/standard-r6-inner-capacity-r1/REPORT.json': '299761f9f16994e17da2e43e8f6febb8a10438e7909dc0a40081687163e0a182',
    'recovery/standard-r6-return-outer-inventory-r2-ROOT-COMPARISON.json': '08ecc9371cb5a864d282ef8466d3e1486d61ec896287a1a452d306e43f307c36',
    'recovery/lean-full-r1/PROFILE.json': 'a2bba82744a9b69507513ec0f5ab0166302cd92255f19348c420bcb1afc8e158',
    'recovery/lean-standard-r1/PROFILE.json': '330fbf51dbdb3527fea06406367514026458b7ee305cd4db72cc5ee073c96221',
    'recovery/sample-optional-r1/profile-final/PROFILE.json': '0901c0ad9d94be4c4f44d71efa0e3b1d375222b826052fde72bbb6c62150e611',
    'recovery/content-capacity-r1/REGRESSION-BUDGET-REVIEW.json': '9520bbcd4e02081d49909bb2a4982fdfb681ddc29e7f6e2d8a6b26770a866d3a',
}

def require(value, message):
    if not value:
        raise ValueError(message)

def pin(path):
    path = Path(path).absolute()
    with path.open('rb') as stream:
        digest = hashlib.file_digest(stream, 'sha256').hexdigest()
    return dict(path=str(path), bytes=path.stat().st_size, sha256=digest)

def checked(record):
    require(pin(record['path']) == record, 'exact recorded file changed: '+record['path'])
    return Path(record['path'])

def content(native, validated, standard):
    inventory = native['inventory']
    require(native['passed'] is True and validated['complete_persistent_inventory'] is True,
            'completed validated inventory required')
    require(inventory['full_directory_and_file_reads'] is True, 'full native reads required')
    entries = inventory['entries']; reads = inventory['files']; directories = inventory['directories']
    require(len({r['path'] for r in entries}) == len(entries), 'duplicate entry')
    require(len({r['path'] for r in reads}) == len(reads), 'duplicate file receipt')
    files = {r['path']:r for r in entries if not r['attr'] & 16}
    require(set(files) == {r['path'] for r in reads}, 'complete file/receipt mapping required')
    for r in reads:
        f = files[r['path']]
        require(r['EOF'] is True and type(r['close']) is int and r['close'] == 0 and
                type(r['read_bytes']) is int and r['read_bytes'] == f['bytes'] and
                r['sha256'] == f['sha256'], 'file content/EOF/close mismatch')
    expected_dirs = {'A:\\'} | {r['path']+'\\' for r in entries if r['attr'] & 16}
    require(len(directories) == len(expected_dirs) and {r['path'] for r in directories} == expected_dirs and
            all(r['clean_end'] is True and r['closed_if_opened'] is True for r in directories),
            'complete directory end/close mapping required')
    groups = {'resource_E_I':[], 'legacy_log':[], 'copied_en_samples':[], 'settings':[], 'zero_length_files':[]}
    targets = {r['target'].replace('/', '\\'):r for r in standard['files']}
    en = [r for r in validated['sample_content_matches'] if r['locale'] == 'en']
    require(len(en) == 2 and all(r['matching_Documents_files'] for r in en), 'two actual en content matches required')
    sample_paths = {p:(r['source_bytes'], r['source_sha256']) for r in en for p in r['matching_Documents_files']}
    for path, row in files.items():
        if path in targets:
            require(all(row[k] == targets[path][k] for k in ('bytes', 'sha256')), 'resource identity differs')
            group = 'resource_E_I'
        elif path in sample_paths:
            require((row['bytes'],row['sha256']) == sample_paths[path], 'sample content differs')
            group = 'copied_en_samples'
        elif row['bytes'] == 0:
            group = 'zero_length_files'
        elif path == 'A:\\phoe-log.bin':
            require(row['bytes'] == 2 << 20, 'observed logger capacity differs')
            group = 'legacy_log'
        elif path == 'A:\\phoenix\\syst\\settings\\current.zip':
            group = 'settings'
        else:
            raise ValueError('unclassified content must not disappear: '+path)
        groups[group].append(row)
    total = sum(r['bytes'] for r in files.values())
    require(total == inventory['total_file_bytes'] == validated['total_read_bytes'], 'file sum differs')
    require(len(files) == validated['files'] and len(entries) == validated['entries'], 'counts differ')
    require(native['logical_before'] == native['logical_after'] and native['generation_before'] == native['generation_after'] and
            native['logical_mutation_attempts'] == 0 and native['raw_unchanged'] is True, 'readonly input changed')
    return dict(directory_count_including_root=len(directories), file_count=len(files),
        file_payload_bytes=total, groups={k:dict(bytes=sum(r['bytes'] for r in v), files=v) for k,v in groups.items()},
        all_file_bytes_EOF_and_close=True, all_directory_native_end_and_close=True,
        en_sample_sources=en, samples_retained=True, initialized_marker=validated['initialized_marker'],
        initialized_marker_is_file_not_RAM_path_byte=True)

def accounting(native, payload_bytes):
    c = native['native_capacity']; before=c['before_inventory']; after=c['after_inventory']
    keys=set(before)-{'lower_unclassified_words'}
    require(all(before[k] == after[k] for k in keys) and c['readonly_counts_stable'] is True,
            'proven capacity fields changed')
    b=before['cluster_bytes']; total=before['reported_total_clusters']*b
    available=before['reported_available_clusters']*b
    adjusted=before['lower_adjusted_available_clusters']*b
    withheld=before['adapter_withheld_clusters']*b
    require(total == c['REL_reported_total_bytes'] and available == c['REL_reported_available_bytes'] and
            adjusted == c['lower_adjusted_available_bytes'] and withheld == c['adapter_withheld_bytes'] and
            adjusted-available == withheld, 'capacity field arithmetic differs')
    require(all(c[k] is None for k in ('inner_allocated_payload_bytes','filesystem_metadata_bytes',
        'total_filesystem_reserved_bytes','physical_NAND_free_bytes','physical_NAND_allocated_bytes')),
        'unmeasured allocation categories must stay unknown')
    return dict(native_query=c, file_payload_bytes=payload_bytes,
        arithmetic_only=dict(total_minus_file_payload_bytes=total-payload_bytes,
            unavailable_minus_file_payload_bytes=total-available-payload_bytes,
            lower_unavailable_minus_file_payload_bytes=total-adjusted-payload_bytes,
            remainders_are_not_metadata_or_allocation_measurements=True),
        measured_free_source='two successful original mounted REL API calls, not subtraction of file bytes',
        physical_NAND_measurement=False)

def build(workspace):
    from lean.resource_profiles import verify
    w=Path(workspace).absolute(); inputs=[]; values={}
    for rel, sha in EXPECTED.items():
        p=pin(w/rel); require(p['sha256']==sha, 'unexpected evidence revision: '+rel)
        inputs.append(p); values[rel]=json.loads((w/rel).read_text())
    inner=values['recovery/standard-r6-inner-capacity-r1/REPORT.json']
    outer=values['recovery/standard-r6-return-outer-inventory-r2-ROOT-COMPARISON.json']
    native=json.loads(checked(inner['native_result']).read_text())
    monitor=json.loads(checked(inner['monitored_executor']).read_text())
    request=json.loads(checked(inner['request']).read_text())
    require(monitor['passed'] is True and monitor['native_result']==inner['native_result'] and
        monitor['request']==inner['request']==native['request'] and monitor['outer_monitor_enforced'] is True,
        'pinned report/executor/native chain differs')
    required=[inner['request'],inner['native_result'],inner['monitored_executor']]+monitor['output_files']
    for p in required: checked(p)
    require(len(monitor['output_files'])==8 and len({p['path'] for p in monitor['output_files']})==8,
            'eight original output roles required')
    require(native['native_capacity']==inner['native_capacity'], 'validated capacity report differs')
    profiles={}
    for name,rel in [('Full','recovery/lean-full-r1/PROFILE.json'),('Standard','recovery/lean-standard-r1/PROFILE.json'),
                     ('Experimental','recovery/sample-optional-r1/profile-final/PROFILE.json')]:
        p=w/rel; record=verify(p)
        profiles[name]=dict(manifest=pin(p),contract=record['contract_sha256'],files=record['files'],
            E_I_file_payload_bytes=sum(f['bytes'] for f in record['files']),samples_retained=record['samples_retained'])
        inputs += [pin(p.parent/f['path']) for f in record['files']]
        inputs.append(pin(p.parent/'INVENTORY.json'))
        if record.get('copy_code_source'):inputs.append(record['copy_code_source'])
    inputs.append(pin(w/'recovery/lean-inputs/resource.pnrs.tns'))
    summary=content(native,inner,values['recovery/lean-standard-r1/PROFILE.json'])
    capacity=accounting(native,summary['file_payload_bytes'])
    require(outer['passed'] is True and outer['native_write_attempts']==0 and outer['original_backup_retained_byte_exact'] is True,
            'actual original outer comparison required')
    for field in ('monitored_complete_inventory','before_actual_manifest','after_actual_manifest'):checked(outer[field])
    canonical=next(r['after'] for r in outer['exact_changed_entries'] if r['path']=='A:\\phoe-os.pnsc')
    logical_bytes=capacity['native_query']['REL_reported_total_bytes']
    overhead=canonical['bytes']-logical_bytes
    require(overhead==22528 and canonical['bytes']==outer['comparison']['canonical_bytes'], 'format3 size differs')
    original_file=outer['original_backup']['bytes']; full_logical=15555*2048
    require(original_file==full_logical+overhead, 'retained original container geometry differs')
    for name,sectors in [('Full',15555),('Standard',8192),('Experimental',8192)]:
        profiles[name].update(planned_or_observed_sectors=sectors,logical_capacity_bytes=sectors*2048,
            format3_file_bytes=sectors*2048+overhead,REL_API_available_bytes=(capacity['native_query']['REL_reported_available_bytes'] if name=='Standard' else None),
            actual_inner_inventory_measured=name=='Standard',experimental_volume_executed=False if name=='Experimental' else None)
    return dict(schema='si34-r6-content-capacity-derived-report/1',source_base='0fe7d7613cb018e64098846c25573a9be02e7afb',
        inputs=inputs,original_validated_report=pin(w/'recovery/standard-r6-inner-capacity-r1/REPORT.json'),
        frozen_validation_scope='Original b23eac report already completed full validation; this tool hashes pinned receipts and recomputes content/accounting only.',
        exact_request_interpreter=request['worker_argv'][0],new_ARM_calls=False,new_volume=False,
        resource_regression_budget_review=pin(w/'recovery/content-capacity-r1/REGRESSION-BUDGET-REVIEW.json'),
        inner_snapshot_boundary=inner['source_pair']['Home_RESULT'],inner_capture=request['capture_result'],
        inner=summary,capacity=capacity,profiles=profiles,
        candidate_differences=dict(Full_to_Standard_E_I_bytes=profiles['Full']['E_I_file_payload_bytes']-profiles['Standard']['E_I_file_payload_bytes'],
            Standard_to_Experimental_E_I_bytes=profiles['Standard']['E_I_file_payload_bytes']-profiles['Experimental']['E_I_file_payload_bytes'],
            canonical_file_size_difference_from_retained_original=original_file-canonical['bytes'],
            experimental_same_geometry_file_size_saving=0,experimental_actual_API_free_delta=None,
            fresh_en_copies_potentially_avoided_bytes=summary['groups']['copied_en_samples']['bytes'],
            copied_sample_saving_measured_for_experimental=False,backup_still_retained=True),
        format3=dict(inner_logical_bytes=logical_bytes,outer_canonical_file=canonical,fixed_layout_bytes_outside_logical=overhead,
            fixed_layout_is_not_REL_metadata_or_NAND_overhead=True),
        outer_after_return=dict(comparison=pin(w/'recovery/standard-r6-return-outer-inventory-r2-ROOT-COMPARISON.json'),
            file_count=outer['file_count'],file_payload_bytes=outer['file_payload_bytes'],native_API_capacity=outer['outer_API_capacity'],
            original_backup=outer['original_backup'],same_time_as_inner_Home_capture=False,
            canonical_hash_may_differ_from_Home_capture=True),
        qualification=dict(native_persistent_file_inventory=True,native_available_capacity=True,
            live_GUI_RAM_inventory=False,all_app_regression=False,power_loss_recovery=False,
            metadata_and_total_reserve_separated=False,physical_NAND_allocation_measured=False,
            experimental_copy_parser_or_GUI=False,optional_user_document_import=False),
        sources=[pin(ROOT/name) for name in ('tools/report_si34_content_capacity.py',
            'tools/lean/resource_profiles.py','tools/lean/sample_optional.py',
            'legacy/CM24/source/boot/tools/resource_payload.py')])

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--workspace',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
    a=p.parse_args();result=build(a.workspace)
    with a.output.open('x') as f:f.write(json.dumps(result,indent=2)+'\n')
    print(json.dumps(pin(a.output)))
