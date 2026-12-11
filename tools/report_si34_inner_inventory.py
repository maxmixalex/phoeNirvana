#!/usr/bin/env python3
"""Compare completed persistent inner-file inventory with retained sample bytes."""
import argparse
import json
from pathlib import Path,PureWindowsPath,PurePosixPath
from prepare_si34_inner_inventory import checked,pin,require

def report(request_path):
    from run_si34_inner_rel import validate_completed
    request_pin=pin(request_path);request,out,result,monitor=validate_completed(request_path)
    result_path=out/'RESULT.json'
    from si34_inner_capacity import validate as validate_capacity
    native_capacity=validate_capacity(result['calls'],result['capacity_queries'],result['capacity_events'],
        (out/'capacity.ram.bin').read_bytes(),8192)
    rows=result['inventory']['entries'];files=result['inventory']['files']
    require(len(rows)<=512 and len({r['path']for r in rows})==len(rows),'bounded unique inventory required')
    actual={r['path']:r for r in files};disk_files={r['path']:r for r in rows if not r['attr']&16}
    require(set(actual)==set(disk_files),'every file must have readback receipt')
    for path,row in disk_files.items():
        f=actual[path];require(f['EOF'] and f['close']==0 and f['read_bytes']==row['bytes'] and
            f['sha256']==row['sha256'],'incomplete file read/EOF/close')
    marker='A:\\phoenix\\syst\\settings\\initialized'
    documents=[r for r in rows if r['path'].lower().startswith('a:\\documents\\')]
    from lean.resource_profiles import verify
    resource=verify(request['resource_profile']['path'])
    require(resource['samples_retained'] and resource['sample_dependency_edges']==request['sample_edges'],
            'retained resource source changed')
    matches=[]
    for edge in request['sample_edges']:
        locale=PurePosixPath(edge['resource'][1]).parts[1]
        matches.append(dict(locale=locale,source_member=edge['resource'][1],
            source_bytes=edge['bytes'],source_sha256=edge['sha256'],suggested_title=edge['target_name'],
            matching_Documents_files=[r['path']for r in documents if not r['attr']&16 and
                r['bytes']==edge['bytes'] and r['sha256']==edge['sha256']],
            destination_filename_not_assumed=True))
    return dict(schema='si34-Home-persistent-inner-inventory/3-capacity',monitored_executor=pin(out.parent/'EXECUTOR-RESULT.json'),request=request_pin,
        native_result=pin(result_path),source_pair=request['source_pair'],
        complete_persistent_inventory=True,entries=len(rows),files=len(files),
        total_read_bytes=sum(f['read_bytes']for f in files),documents=documents,
        native_capacity=native_capacity,REL_reported_available_bytes=native_capacity['REL_reported_available_bytes'],
        geometry_bytes=8192*2048,geometry_minus_file_bytes_is_not_free=True,
        initialized_marker=next((r for r in rows if r['path']==marker),None),
        initialized_marker_readable=marker in actual,
        marker_not_proof_of_all_samples=True,samples_retained=True,sample_content_matches=matches,
        en_samples_all_found=all(m['matching_Documents_files']for m in matches if m['locale']=='en'),
        initialized_RAM_flag_not_read_here=True,GUI_document_cache_qualified=False,
        original_sample_copy_overwrite_safe=False,optional_import_implemented=False,
        power_loss_recovery_qualified=False,physical_hardware_qualified=False)

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--request',type=Path,required=True)
    p.add_argument('--output',type=Path,required=True);a=p.parse_args()
    value=report(a.request)
    with a.output.open('x')as f:f.write(json.dumps(value,indent=2)+'\n')
    print(json.dumps(pin(a.output)))
