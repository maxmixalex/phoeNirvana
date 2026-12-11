#!/usr/bin/env python3
"""Bind a future launcher to the exact physical1792 offline tuple.

Reuses the existing byte/MMU audits, but records current catalog semantics
instead of changing the frozen preflight-r2 lineage. No package is emitted.
"""
import argparse
import json
from pathlib import Path
import sys

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from si34_launcher_manifest import (ROOT,check,read_json,pinned,file_pin,
    normalized_identity,verify_runtime,verify_payload,require_offline_build)
from phoeplatform.storage import LEGACY_TUPLE,STANDARD_TUPLE,CM_POWER_TUPLES,CM_NEST_TUPLES,runtime_binding


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('request','runtime','stock31-raw','cm24-raw','cm24-captured-raw','output'):
        p.add_argument('--'+name,type=Path,required=True)
    p.add_argument('--payload',type=Path)
    a=p.parse_args();request=read_json(a.request)
    source_paths={name:getattr(a,name) for name in ('stock31_raw','cm24_raw','cm24_captured_raw')}
    platform=require_offline_build(request,source_paths)
    check(platform['qualified_tuple_id'] in (LEGACY_TUPLE,STANDARD_TUPLE,*CM_POWER_TUPLES,*CM_NEST_TUPLES) and
        platform['storage_backend']=='original-physical' and platform['model_execution_authorized'] is False,
        'requires the exact offline physical1792 tuple with no execution authorization')
    runtime=read_json(a.runtime);layout=platform['layout']
    check(runtime['stock_raw']==platform['input_files']['cm24_raw'] and
        runtime['captured_raw']==platform['input_files']['cm24_captured_raw'],'runtime firmware differs')
    check(runtime['reserved_start']==layout['resident_start'] and
        runtime['reserved_end']==layout['resident_end'] and
        runtime['resident_reservation_kib']*1024==layout['resident_reservation_bytes'],
        'runtime layout differs from selected exact tuple')
    image=pinned(runtime['model_image'],24*1024*1024)
    capsule_path=pinned(runtime['bound_capsule'],1024*1024);capsule=read_json(capsule_path)
    check(capsule['source_sha256']==platform['input_files']['stock31_raw']['sha256'],'resident source differs')
    blob=pinned(runtime['bound_capsule_image'],2*1024*1024)
    pinned(capsule['initial_elf'],1024*1024)
    storage=runtime_binding(platform,runtime)
    integrity=verify_runtime(runtime,capsule,image.read_bytes(),blob.read_bytes(),storage=storage)
    expected=normalized_identity(image,False)
    payload=verify_payload(a.payload,expected) if a.payload else None
    check(file_pin(image)==runtime['model_image'],'image changed')
    result=dict(schema='si34-launcher-offline-manifest/2',offline_audit_completed=True,
        source_request=file_pin(a.request),
        source_platform_tuple=dict(id=platform['qualified_tuple_id'],catalog=platform['catalog'],
            inputs=platform['input_files'],declared_layout=layout,storage_backend=platform['storage_backend'],
            actual_input_bytes_verified=True),
        source_admission_code=file_pin(ROOT/'host/phoeplatform/__init__.py'),
        source_admission_evidence=platform.get('evidence_files'),
        runtime=file_pin(a.runtime),initial_image=file_pin(image),bound_capsule=file_pin(capsule_path),
        integrity=integrity,candidate_layout_matches_catalog=True,
        candidate_storage_backend_matches_catalog=True,proposed_zero_binding_image=expected,
        payload_verification=payload,offline_candidate_build_allowed=True,
        model_execution_authorized=False,stock_handoff_qualified=False,physical_launch_allowed=False,
        launcher_package_ready=False,frozen_r2_lineage_modified=False,
        remaining_requirements=['Actual ordinary PRG context and complete preflight observation',
            'Live VFS ownership and full-volume unmount with verified rollback before UI return',
            'Integrated ordinary PRG, SRAM decode and resident initialization execution',
            'Complete retained dependency closure and protocol1 acknowledged-descriptor corruption qualification'],
        writes_performed='this new metadata only',tool=file_pin(Path(__file__)),
        byte_audit_code=file_pin(ROOT/'tools/si34_launcher_manifest.py'))
    if storage:
        result['storage_binding_code']=file_pin(ROOT/'host/phoeplatform/storage.py')
        result['storage_binding']=storage
    a.output.parent.mkdir(parents=True,exist_ok=True)
    with a.output.open('x')as f:f.write(json.dumps(result,indent=2)+'\n')
    print(json.dumps(dict(report=file_pin(a.output),candidate_layout_matches_catalog=True,
        candidate_storage_backend_matches_catalog=True,physical_launch_allowed=False)))


if __name__=='__main__':main()
