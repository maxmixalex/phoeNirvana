#!/usr/bin/env python3
"""Audit a separately built nine-module diagnostic; does not grant guest entry."""
import argparse
import json
from pathlib import Path
import sys

from si34_diagnostic_after_log import (ROOT, SCHEMA, checked, check, exact, pin, read, runtime_delta, capsule_provenance)
from plan_si34_diagnostic_after_log import BASE_BUILD, validate_request


def candidate_lineage(request, candidate_path):
    output = Path(request['candidate_output'])
    check(Path(candidate_path).resolve(strict=True) == output/'CANDIDATE.json', 'candidate output role differs')
    candidate = read(candidate_path)
    check(candidate['schema'] == 'phoe-si34-offline-candidate-build/1' and
          candidate['build_complete'] is True and candidate['inputs_unchanged'] is True and
          candidate['source_tracked_clean'] is True and candidate['diagnostic_only'] is True and
          candidate['source_commit'] == request['source']['commit'] and
          candidate['inputs'] == request['inputs'] and exact(candidate['features'], request['features']),
          'completed separately built diagnostic lineage required')
    for key in ('whole_system_accepted','normal_return_accepted','Ndless_installation_proven',
                'hardware_admitted','model_executed','NAND_written'):
        check(candidate[key] is False, 'build cannot assert execution qualification: '+key)
    expected_paths = dict(runtime='runtime/runtime.json', runtime_image='runtime/runtime.model.bin',
                          payload='payload.pncz.tns', launcher='launcher/launcher-live-vfs-experimental.tns',
                          launcher_build='launcher/BUILD.json', audit='AUDIT.json')
    for role, relative in expected_paths.items():
        check(checked(candidate[role]) == output/relative, 'candidate artifact role differs: '+role)
    for spec in candidate['input_files']: checked(spec)
    check(exact(candidate['input_files'],request['build_recipe']['input_files']), 'complete candidate input roles differ')
    stages = candidate['stages']
    check([s['name'] for s in stages] == ['resident','capsule','runtime','audit','payload','launcher'] and
          all(type(s['returncode']) is int and s['returncode'] == 0 for s in stages),
          'complete exact build pipeline stages required')
    for stage in stages:
        check(checked(stage['log']) == output/(stage['name']+'.log'), 'build stage log role differs')
        check(exact(stage['command'],request['build_recipe']['stage_commands'][stage['name']]),
              'actual build stage command differs: '+stage['name'])
    build = read(candidate['launcher_build']['path'])
    runtime = read(candidate['runtime']['path'])
    check(build['runtime'] == candidate['runtime'] and build['audit'] == candidate['audit'] and
          build['paired_payload'] == candidate['payload'] and runtime['model_image'] == candidate['runtime_image'],
          'diagnostic artifact aliases differ')
    return candidate, build, runtime


def create(request_path, candidate_path):
    request_pin = pin(request_path)
    request = validate_request(request_path)
    candidate_pin = pin(candidate_path)
    candidate, new_build, new_runtime = candidate_lineage(request, candidate_path)
    # Reuse generic actual BUILD/ELF/PNCZ checks in this new source tree. The
    # existing runtime_delta() seven-to-eight revision policy is NOT called or
    # modified. This separate policy below supplies the eight-to-nine contract.
    sys.path.insert(0, str(ROOT/'tools/si34_launcher_handoff'))
    import installed_runtime_revision as common
    check(Path(common.__file__).resolve() == ROOT/'tools/si34_launcher_handoff/installed_runtime_revision.py',
          'different already-loaded generic BUILD checker')
    contract = common.build_audit(Path(candidate['launcher_build']['path']))
    production_revision = read(checked(request['production']['production_revision']))
    old_contract = production_revision['new_candidate_contract']
    check(exact(common.content_identity(old_contract['tuple']), common.content_identity(contract['tuple'])) and
          old_contract['storage'] == contract['storage'] and old_contract['binding'] == contract['binding'],
          'diagnostic changed original platform/storage/resource identity')
    old_build = read(BASE_BUILD)
    check(new_build['original_function_identity'] == old_build['original_function_identity'] and
          new_build['ordinary_proof'] == old_build['ordinary_proof'], 'Launcher native source/proof changed')
    launcher_sources = common.launcher_sources(old_build, new_build)
    launcher = common.launcher_binding(new_build, contract)
    old_runtime = read(checked(old_build['runtime']))
    delta = runtime_delta(old_runtime, new_runtime, checked(old_runtime['model_image']).read_bytes(),
                          checked(new_runtime['model_image']).read_bytes(),
                          request['features']['native_save']['path'], request['features']['native_boot_recovery']['path'],
                          request['features']['native_oom_probe']['path'])
    check(exact(delta['module_contract'], request['module_contract']), 'module contract changed after build')
    artifact_provenance = capsule_provenance(old_runtime, new_runtime, request['candidate_output'])
    check(exact(candidate_lineage(request, candidate_path), (candidate, new_build, new_runtime)),
          'diagnostic output artifacts changed while auditing')
    check(pin(request_path) == request_pin and pin(candidate_path) == candidate_pin and
          exact(validate_request(request_path), request), 'diagnostic input/source changed while auditing')
    return dict(schema=SCHEMA, tool=pin(__file__), request=request_pin, candidate=candidate_pin,
                production_revision=request['production']['production_revision'],
                production_completion=request['production_completion'], old_BUILD=pin(BASE_BUILD),
                new_BUILD=candidate['launcher_build'], new_runtime=candidate['runtime'],
                new_candidate_contract=contract, runtime_delta=delta, runtime_artifact_provenance=artifact_provenance, launcher_binding=launcher,
                launcher_sources=launcher_sources, diagnostic_only=True,
                actual_native_NULL_observed=False, ordinary_second_save_retry_qualified=False,
                production_acceptance_inherited=False, old_installed_revision_schema_reused=False,
                old_completion_rewritten=False, ordinary_execution_admission=False,
                explicit_diagnostic_upload_UI_lane_required=True, guest_executed=False,
                physical_execution_allowed=False)


def verify(path):
    before = pin(path); value = read(path)
    check(value.get('schema') == SCHEMA and value.get('tool') == pin(__file__), 'diagnostic revision schema/reader differs')
    expected = create(checked(value['request']), checked(value['candidate']))
    check(exact(expected, value) and pin(path) == before, 'diagnostic revision no longer matches original evidence')
    return value


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--request', type=Path)
    parser.add_argument('--candidate', type=Path)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--verify', type=Path)
    args = parser.parse_args()
    if args.verify:
        check(not any((args.request,args.candidate,args.output)), 'separate verification mode required')
        verify(args.verify); result = pin(args.verify)
    else:
        check(all((args.request,args.candidate,args.output)), 'request/candidate/output required')
        check(not args.output.exists(), 'new diagnostic revision output required')
        value = create(args.request,args.candidate)
        with args.output.open('x') as f: f.write(json.dumps(value,indent=2)+'\n')
        result = pin(args.output)
    print(json.dumps(dict(diagnostic_revision=result, ordinary_execution_admission=False, guest_executed=False)))


if __name__ == '__main__': main()
