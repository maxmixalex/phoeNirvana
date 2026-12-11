#!/usr/bin/env python3
"""Independent successor for two resident provenance aliases, no build or guest.

The actual candidate and its original2cd request/source remain frozen. This
reader explicitly replays that admission using its pinned original helpers;
it neither modifies nor monkeypatches the rejected original policy.
"""
import argparse
import copy
import hashlib
import importlib
import json
from pathlib import Path
import sys

WORK=Path(__file__).resolve().parents[2]
FROZEN=WORK/'phoe-oom-ordinary-cp15'
REQUEST_SHA='bd8a023403313b494a562a7f28c82c1950caf384fd96ea350ad118901e87aaac'
CANDIDATE_SHA='75cb3feb01ad5de5e4e1b31f506dddeb69d31d1c70ff152c2dbf00a38e8a22c9'
FAILURE=WORK/'recovery/diagnostic-postbuild-r2/MONITOR.json'
FAILURE_SHA='96dbb0a34b5de41cc517a4de58e304da071fb185c775c7b44e67a0c28d3f521d'
SCHEMA='si34-standard-after-log-diagnostic-provenance-r2/1'
SOURCES={
 'admit_si34_diagnostic_after_log.py':'48ab4b2410f7503ecbde7660dfbf6d8aedaaa4896de42a14ef26c0bf8198046c',
 'si34_diagnostic_after_log.py':'f3617e2e0904a37f10ae2facb8fa1a494a8d4983e75c376d2754ace29e5bf50e',
 'plan_si34_diagnostic_after_log.py':'9bfd7b313c4115b883701b178de3ad5d4b701479e84c3993ef963bcc1c5162f4',
}
def require(value,message):
    if not value:raise ValueError(message)
def file_pin(path):
    path=Path(path).resolve(strict=True)
    with path.open('rb')as stream:digest=hashlib.file_digest(stream,'sha256').hexdigest()
    return dict(path=str(path),bytes=path.stat().st_size,sha256=digest)
def frozen_helpers():
    pins={name:file_pin(FROZEN/'tools'/name)for name in SOURCES}
    require(all(pins[n]['sha256']==h for n,h in SOURCES.items()),'frozen original helper bytes changed')
    for name in SOURCES:
        module=sys.modules.get(name[:-3])
        require(module is None or Path(module.__file__).resolve()==FROZEN/'tools'/name,
                'different already loaded frozen helper')
    sys.path.insert(0,str(FROZEN/'tools'))
    f=importlib.import_module('admit_si34_diagnostic_after_log')
    d=importlib.import_module('si34_diagnostic_after_log')
    require(f.ROOT==d.ROOT==FROZEN,'frozen helpers resolved to another source root')
    require(pins=={name:file_pin(FROZEN/'tools'/name)for name in SOURCES},'frozen helpers changed during import')
    return f,d,pins


def resident_aliases(before,after,old_build,new_build,d):
    """Exact ordered two-role closure; all other resolution fields unchanged."""
    check=d.check
    old=before['input_resolution'];new=after['input_resolution']
    check(type(old)is dict and type(new)is dict and old.get('schema')=='immutable-receipt-relocation/1',
          'original immutable resolution schema required')
    check(type(old.get('files'))is list and type(new.get('files'))is list and len(old['files'])==len(new['files'])>=2,
          'complete ordered resolution records required')
    expected=copy.deepcopy(old);proof=[]
    for index,role,top in [(0,'elf','initial_elf'),(1,'profile_image','initial_profile_image')]:
        for capsule,build,resolution in [(before,old_build,old),(after,new_build,new)]:
            row=resolution['files'][index]
            check(type(row)is dict and set(row)=={'original_pin','resolved_pin','explicitly_relocated'},
                  'exact resident resolution record fields required')
            check(row['explicitly_relocated']is False,'current resident artifact is not a historical relocation')
            check(d.exact(row['original_pin'],row['resolved_pin'])and
                  d.exact(row['original_pin'],build[role])and d.exact(build[role],capsule[top]),
                  'ordered resident alias must equal its actual BUILD and capsule role')
            d.checked(build[role])
        check(d.same_content(old_build[role],new_build[role]),'resident alias bytes or SHA changed')
        expected['files'][index]=copy.deepcopy(new['files'][index])
        proof.append(dict(index=index,BUILD_role=role,capsule_role=top,old=old_build[role],new=new_build[role],
                          alias_keys=['original_pin','resolved_pin'],explicitly_relocated=False))
    check(d.exact(new,expected),'resolution changed beyond exactly two current resident aliases')
    return expected,proof


def capsule_provenance_r2(old,new,output,d):
    """Original full policy plus exactly the two actual resident alias records."""
    check=d.check;checked=d.checked;read=d.read;exact=d.exact
    output=Path(output);old_root=Path(old['sources'][0]['path']).parents[2]
    old_output=Path(old['model_image']['path']).parent.parent
    roles=dict(capsule='capsule/capsule.json',bound_capsule='runtime/resident-bound-capsule.json',
        capsule_image='capsule/pages.bin',bound_capsule_image='runtime/resident-bound-pages.bin',
        elf='runtime/gateway.elf',model_image='runtime/runtime.model.bin')
    for role,relative in roles.items():
        check(checked(new[role])==output/relative,'diagnostic runtime artifact role differs: '+role)
    for role in ('elf','capsule_image','bound_capsule_image'):
        checked(old[role]);check(d.same_content(old[role],new[role]),'unchanged resident/gateway artifact bytes differ: '+role)
    before=read(checked(old['capsule']));after=read(checked(new['capsule']))
    check(checked(before['source'])==old_root/'tools/publish_si3_resident_physical.py'and
          checked(after['source'])==FROZEN/'tools/publish_si3_resident_physical.py'and
          d.same_content(before['source'],after['source']),'capsule publisher identity differs')
    expected=copy.deepcopy(before)
    for key,relative in [('initial_elf','resident/resident31.elf'),('initial_profile_image','resident/profile-image.bin')]:
        checked(before[key]);check(checked(after[key])==output/relative and d.same_content(before[key],after[key]),
                                  'capsule original resident artifact differs: '+key)
        expected[key]=after[key]
    check(checked(after['build_receipt'])==output/'resident/BUILD.json','capsule resident BUILD role differs')
    old_build=read(checked(before['build_receipt']));new_build=read(checked(after['build_receipt']))
    expected_build=d.relocate_metadata(old_build,old_root,FROZEN,old_output,output)
    check(exact(new_build,expected_build),'resident BUILD changed beyond exact source/output relocation')
    def validate_pins(value):
        if type(value)is dict:
            if set(value)=={'path','bytes','sha256'}:checked(value)
            else:
                for child in value.values():validate_pins(child)
        elif type(value)is list:
            for child in value:validate_pins(child)
    validate_pins(new_build)
    resolution,aliases=resident_aliases(before,after,old_build,new_build,d)
    expected.update(build_receipt=after['build_receipt'],source=after['source'],input_resolution=resolution)
    check(exact(after,expected),'capsule changed beyond exact provenance roles and resident aliases')
    old_bound=read(checked(old['bound_capsule']));new_bound=read(checked(new['bound_capsule']))
    check(exact(old_bound['input_resolution'],before['input_resolution'])and
          exact(new_bound['input_resolution'],after['input_resolution']),'bound resolution differs from its source capsule')
    expected_bound=copy.deepcopy(old_bound)
    for key in ('initial_elf','initial_profile_image','build_receipt','source'):expected_bound[key]=after[key]
    expected_bound['input_resolution']=resolution
    binding=old_bound['gateway_binding']
    check(binding['source_capsule']==old['capsule']and binding['source_image']==old['capsule_image']and
          binding['gateway_elf']==old['elf'],'production gateway provenance differs')
    expected_bound['gateway_binding'].update(source_capsule=new['capsule'],source_image=new['capsule_image'],gateway_elf=new['elf'])
    check(exact(new_bound,expected_bound),'bound capsule changed beyond exact provenance/alias/gateway roles')
    return dict(artifact_roles=roles,production_source_root=str(old_root),diagnostic_source_root=str(FROZEN),
        production_output=str(old_output),diagnostic_output=str(output),original_resident_BUILD=before['build_receipt'],
        diagnostic_resident_BUILD=after['build_receipt'],exact_resident_BUILD_relocation=True,
        exact_capsule_and_bound_metadata=True,unchanged_resident_ELF_profile_and_page_bytes=True,
        current_resident_aliases=aliases,general_path_replacement_allowed=False,
        historical_resolution_records_and_all_other_fields_unchanged=True)


def create(request_path,candidate_path):
    f,d,pins=frozen_helpers();tool=file_pin(__file__)
    request_pin=d.pin(request_path);candidate_pin=d.pin(candidate_path)
    require(request_pin['sha256']==REQUEST_SHA and candidate_pin['sha256']==CANDIDATE_SHA,'only exact preserved actual build/request')
    failed=file_pin(FAILURE);require(failed['sha256']==FAILURE_SHA,'original failed admission receipt changed')
    prior=d.read(FAILURE)
    require(prior['passed']is False and prior['returncode']==1 and prior['cleanup_completed']is True and
            prior['request']==request_pin and prior['candidate']==candidate_pin,'original failed admission identity differs')
    d.checked(prior['stderr'])
    require('capsule content changed beyond four exact provenance roles'in Path(prior['stderr']['path']).read_text(),
            'original failed gate evidence differs')
    request=f.validate_request(request_path)
    candidate,new_build,new_runtime=f.candidate_lineage(request,candidate_path)
    sys.path.insert(0,str(FROZEN/'tools/si34_launcher_handoff'))
    common=importlib.import_module('installed_runtime_revision')
    d.check(Path(common.__file__).resolve()==FROZEN/'tools/si34_launcher_handoff/installed_runtime_revision.py',
            'different already-loaded generic BUILD checker')
    contract=common.build_audit(Path(candidate['launcher_build']['path']))
    production_revision=d.read(d.checked(request['production']['production_revision']))
    old_contract=production_revision['new_candidate_contract']
    d.check(d.exact(common.content_identity(old_contract['tuple']),common.content_identity(contract['tuple']))and
            old_contract['storage']==contract['storage']and old_contract['binding']==contract['binding'],
            'diagnostic changed original platform/storage/resource identity')
    old_build=d.read(f.BASE_BUILD)
    d.check(new_build['original_function_identity']==old_build['original_function_identity']and
            new_build['ordinary_proof']==old_build['ordinary_proof'],'Launcher native source/proof changed')
    launcher_sources=common.launcher_sources(old_build,new_build);launcher=common.launcher_binding(new_build,contract)
    old_runtime=d.read(d.checked(old_build['runtime']))
    delta=f.runtime_delta(old_runtime,new_runtime,d.checked(old_runtime['model_image']).read_bytes(),
        d.checked(new_runtime['model_image']).read_bytes(),request['features']['native_save']['path'],
        request['features']['native_boot_recovery']['path'],request['features']['native_oom_probe']['path'])
    d.check(d.exact(delta['module_contract'],request['module_contract']),'module contract changed after build')
    provenance=capsule_provenance_r2(old_runtime,new_runtime,request['candidate_output'],d)
    d.check(d.exact(f.candidate_lineage(request,candidate_path),(candidate,new_build,new_runtime)),
            'diagnostic output artifacts changed while auditing')
    d.check(d.pin(request_path)==request_pin and d.pin(candidate_path)==candidate_pin and
            d.exact(f.validate_request(request_path),request),'diagnostic input/source changed while auditing')
    require(file_pin(__file__)==tool and file_pin(FAILURE)==failed and
            pins=={name:file_pin(FROZEN/'tools'/name)for name in SOURCES},'reader/original failure/source changed')
    return dict(schema=SCHEMA,tool=tool,frozen_original_helpers=pins,preserved_original_failed_admission=failed,
        request=request_pin,candidate=candidate_pin,production_revision=request['production']['production_revision'],
        production_completion=request['production_completion'],old_BUILD=d.pin(f.BASE_BUILD),new_BUILD=candidate['launcher_build'],
        new_runtime=candidate['runtime'],new_candidate_contract=contract,runtime_delta=delta,
        runtime_artifact_provenance=provenance,launcher_binding=launcher,launcher_sources=launcher_sources,
        diagnostic_only=True,actual_native_NULL_observed=False,ordinary_second_save_retry_qualified=False,
        production_acceptance_inherited=False,old_installed_revision_schema_reused=False,old_completion_rewritten=False,
        ordinary_execution_admission=False,explicit_diagnostic_upload_UI_lane_required=True,
        original2cd_ordinary_lane_accepts_this_successor_schema=False,guest_executed=False,physical_execution_allowed=False)


def verify(path):
    before=file_pin(path);value=json.loads(Path(path).read_text())
    require(value.get('schema')==SCHEMA and value.get('tool')==file_pin(__file__),'successor schema/reader identity differs')
    f,d,_=frozen_helpers();expected=create(d.checked(value['request']),d.checked(value['candidate']))
    require(d.exact(value,expected)and file_pin(path)==before,'successor revision no longer matches exact evidence')
    return value


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--request',type=Path);p.add_argument('--candidate',type=Path);p.add_argument('--output',type=Path)
    p.add_argument('--verify',type=Path);a=p.parse_args()
    if a.verify:
        require(not any((a.request,a.candidate,a.output)),'separate verification mode');verify(a.verify);result=file_pin(a.verify)
    else:
        require(all((a.request,a.candidate,a.output)),'request/candidate/output required')
        require(not a.output.exists()and not a.output.is_symlink(),'fresh successor output required')
        value=create(a.request,a.candidate)
        with a.output.open('x')as stream:stream.write(json.dumps(value,indent=2)+'\n')
        result=file_pin(a.output)
    print(json.dumps(dict(diagnostic_revision=result,ordinary_execution_admission=False,guest_executed=False)))
if __name__=='__main__':main()
