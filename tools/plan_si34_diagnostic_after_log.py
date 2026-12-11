#!/usr/bin/env python3
"""Prepare a separate diagnostic build request; no runtime build by default.

This schema cannot be passed to the old installed revision/1 or app binders.
Actual building is a separate explicit command and still grants no guest entry.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import time

from si34_diagnostic_after_log import (ROOT, checked, check, exact, module_contract, pin, read)
from phoeplatform import require_offline_build
from phoeplatform.storage import verify_binding, STANDARD_TUPLE
WORK = ROOT.parent
SCHEMA = 'si34-standard-after-log-diagnostic-build-request/1'
BASE_BUILD = WORK/'builds/integrated-standard-r6/launcher/BUILD.json'
BASE_BUILD_SHA = '03c24ba2c2eeb9c6e8eff9596cce366f5b560f8cee0ed3d36ec5e7fe66585662'
BASE_REVISION = WORK/'recovery/installed-runtime-revision-r1/REVISION.json'
BASE_REVISION_SHA = 'f835d62e42a3a2c8c574af3584772be6e0dd094677b021f62fa26a6c1bbc38a0'
OLD_READER = WORK/'phoe-lean/tools/si34_launcher_handoff/installed_runtime_revision.py'
OLD_READER_SHA = '349c4c69e9fc2397e87b2b00d57df97a4467be6744b2c66781c561daeb793dad'
MODULES = {
    'native_save': ('recovery/oom-after-log-r1/save/save-publish.json', '01369e8b25b3eb5156e1c76b047a30ecdff8658bd59ad4453d556e3f7d4b76ac'),
    'native_boot_recovery': ('recovery/oom-after-log-r1/boot/boot-recovery.json', '425f41873725f5b22b75807df28b49d1fceab7b938571ac8e05218dbb5bcadf8'),
    'native_oom_probe': ('recovery/oom-after-log-r1/probe-r2/native-oom-probe.json', 'c2877225b32faf2f07b84e8166a0daa44f7f4268857f5c47174af102b07c9a75'),
}
FEATURE_ORDER = ('native_return','native_save','native_boot_recovery','log_progress','python_arena',
                 'native_oom_probe','font_pages','native_inner','native_outer')


def build_recipe(inputs_path, features, output):
    """Exact stage/input reconstruction of the unchanged unified builder."""
    inputs = read(inputs_path)
    check(inputs['schema'] == 'phoe-si34-offline-build-inputs/1', 'explicit offline build inputs required')
    roles = ('compiler','stock31_raw','cm24_raw','cm24_captured_raw','platform_request','ordinary_proof')
    paths = {name:str(checked(inputs[name])) for name in roles}
    platform = require_offline_build(read(paths['platform_request']),
        {name:paths[name] for name in ('stock31_raw','cm24_raw','cm24_captured_raw')})
    storage = verify_binding(checked(inputs['storage_binding']))
    check(platform['qualified_tuple_id'] == STANDARD_TUPLE and
          platform['requested']['storage'] == storage['storage'] and storage['storage']['sectors'] == 8192,
          'existing Standard8192 source/storage tuple required')
    profiles = [str(checked(p)) for p in inputs['physical_profiles']]
    logical = [str(checked(p)) for p in inputs['logical_capsules']]
    for ref in inputs['compiler_dependencies']: checked(ref)
    files = [pin(inputs_path),*[inputs[k] for k in roles],*inputs['physical_profiles'],
             *inputs['logical_capsules'],*inputs['compiler_dependencies'],*features.values(),
             storage['manifest'],*storage['inputs'].values()]
    out = Path(output)
    def stage(tool,args):return [sys.executable,str(ROOT/'tools'/tool),*map(str,args)]
    capsule = ['--build',out/'resident/BUILD.json','--output',out/'capsule']
    for path in profiles:capsule += ['--profile',path]
    for path in logical:capsule += ['--logical-capsule',path]
    for prefix in inputs.get('profile_relocations',[]):capsule += ['--relocate-prefix',prefix]
    runtime = ['--historical-root',ROOT,'--original-raw',paths['cm24_raw'],'--captured-raw',paths['cm24_captured_raw'],
               '--compiler',paths['compiler'],'--capsule',out/'capsule/capsule.json','--sectors','8192',
               '--outer-sectors','59008','--cleanup-fix','--resident-kib','1792','--output',out/'runtime']
    for role,ref in features.items():runtime += ['--'+role.replace('_','-'),ref['path']]
    commands = dict(
        resident=stage('build_si3_resident.py',['--raw',paths['stock31_raw'],'--compiler',paths['compiler'],
            '--container-format','3','--physical','--output',out/'resident','--storage-binding',storage['manifest']['path']]),
        capsule=stage('publish_si3_resident_physical.py',capsule),
        runtime=stage('build_si3_runtime.py',runtime),
        audit=stage('si34_launcher_handoff/audit_physical_v2.py',['--request',paths['platform_request'],
            '--runtime',out/'runtime/runtime.json','--stock31-raw',paths['stock31_raw'],'--cm24-raw',paths['cm24_raw'],
            '--cm24-captured-raw',paths['cm24_captured_raw'],'--output',out/'AUDIT.json']),
        payload=stage('si34_launcher_handoff/emit_live_payload.py',['--audit',out/'AUDIT.json',
            '--output',out/'payload.pncz.tns','--receipt',out/'PAYLOAD.json']),
        launcher=stage('si34_launcher_handoff/build_candidate_v2.py',['--audit',out/'AUDIT.json',
            '--compiler',paths['compiler'],'--payload',out/'payload.pncz.tns','--ordinary-proof',paths['ordinary_proof'],
            '--output',out/'launcher']))
    return dict(input_files=files, stage_commands=commands, storage=storage['manifest'])


def safe_host():
    check(sys.flags.optimize == 0 and not any(k in os.environ for k in
          ('LD_PRELOAD', 'LD_AUDIT', 'LD_LIBRARY_PATH', 'PYTHONOPTIMIZE', 'PYTHONSTARTUP')),
          'unoptimized host without loader injection required')


def baseline():
    """Readmit the real production revision through its own unchanged reader."""
    check(pin(BASE_BUILD)['sha256'] == BASE_BUILD_SHA and pin(BASE_REVISION)['sha256'] == BASE_REVISION_SHA and
          pin(OLD_READER)['sha256'] == OLD_READER_SHA, 'fixed production revision/reader changed')
    before = [pin(p) for p in (BASE_BUILD, BASE_REVISION, OLD_READER)]
    revision = read(BASE_REVISION)
    code = '''import json,sys
from pathlib import Path
p=Path(sys.argv[1]);sys.path[:0]=[str(p.parent),str(p.parent.parent)]
import installed_runtime_revision as r
print(json.dumps(r.verify(Path(sys.argv[2]),Path(sys.argv[3]),Path(sys.argv[4]))))
'''
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE='1', PYTHONNOUSERSITE='1')
    proc = subprocess.run([sys.executable, '-c', code, str(OLD_READER), str(BASE_REVISION),
                           str(checked(revision['completion'])), str(BASE_BUILD)],
                          capture_output=True, text=True, timeout=180, env=env)
    check(proc.returncode == 0, 'original production revision rejected: '+proc.stderr[-1500:])
    check(exact(json.loads(proc.stdout), revision) and before == [pin(p) for p in (BASE_BUILD, BASE_REVISION, OLD_READER)],
          'production revision/source changed while readmitting')
    return revision, dict(production_revision=before[1], production_BUILD=before[0], original_reader=before[2],
                          original_complete_verifier_recomputed=True, old_revision_rewritten=False)


def source_tree():
    commit = subprocess.check_output(['git', '-C', str(ROOT), 'rev-parse', 'HEAD'], text=True).strip()
    check(not subprocess.check_output(['git', '-C', str(ROOT), 'status', '--porcelain'], text=True),
          'commit all diagnostic source changes before request publication')
    paths = sorted(p for prefix in ('tools', 'host', 'src', 'legacy/CM24/source/boot',
                                   'legacy/CM24/source/runtime', 'evidence')
                   for p in (ROOT/prefix).rglob('*') if p.is_file() and '__pycache__' not in p.parts)
    check(all(not p.is_symlink() for p in paths), 'source symlink forbidden')
    return dict(root=str(ROOT), commit=commit,
                git_tree=subprocess.check_output(['git','-C',str(ROOT),'rev-parse','HEAD^{tree}'],text=True).strip(),
                tracked_clean=True, files=[pin(p) for p in paths])


def final_inputs(refs, source):
    """Recheck original facts after long validation, before publishing a request."""
    for ref in refs: checked(ref)
    check(source_tree() == source, 'build source changed during request')


def request_value(output):
    safe_host()
    output = Path(output).absolute()
    check(output == output.resolve(strict=False) and not any(p.is_symlink() for p in (output,*output.parents)),
          'canonical separate candidate output required')
    source = source_tree()
    revision, production = baseline()
    build = read(BASE_BUILD)
    runtime = read(checked(build['runtime']))
    candidate_path = BASE_BUILD.parent.parent/'CANDIDATE.json'
    candidate_pin = pin(candidate_path)
    candidate = read(candidate_path)
    check(candidate['build_complete'] is True and candidate['inputs_unchanged'] is True and
          candidate['diagnostic_only'] is False and candidate['launcher_build'] == pin(BASE_BUILD) and
          candidate['runtime'] == build['runtime'], 'completed production candidate/build lineage required')
    inputs = checked(candidate['inputs'])
    features = dict(candidate['features'])
    for role, (relative, sha) in MODULES.items():
        ref = pin(WORK/relative)
        check(ref['sha256'] == sha, 'reviewed diagnostic module changed: '+role)
        features[role] = ref
    contract = module_contract(runtime, features['native_save']['path'], features['native_boot_recovery']['path'],
                               features['native_oom_probe']['path'])
    check(set(features) == {'native_return','native_outer','python_arena','font_pages','native_inner',
                            'native_save','native_boot_recovery','log_progress','native_oom_probe'},
          'exact nine diagnostic feature roles required')
    for role in set(features)-set(MODULES):
        check(features[role] == candidate['features'][role], 'production module changed: '+role)
    for ref in features.values(): checked(ref)
    features = {role:features[role] for role in FEATURE_ORDER}
    recipe = build_recipe(inputs,features,output)
    argv = [sys.executable, str(ROOT/'tools/build_si34_candidate.py'), '--inputs', str(inputs), '--output', str(output)]
    for role, ref in features.items(): argv += ['--'+role.replace('_','-'), ref['path']]
    final_inputs([production['production_revision'], production['production_BUILD'], production['original_reader'],
                  candidate_pin, build['runtime'], revision['completion'], *recipe['input_files']], source)
    return dict(schema=SCHEMA, source=source, production=production, production_candidate=candidate_pin,
                production_runtime=build['runtime'], production_completion=revision['completion'],
                inputs=candidate['inputs'], features=features, module_contract=contract,
                build_recipe=recipe,
                build_argv=argv, candidate_output=str(output), diagnostic_only=True,
                old_installed_revision_schema_reused=False, original_eight_module_app_gate_unchanged=True,
                build_executed=False, guest_executed=False, NAND_written=False, physical_execution_allowed=False,
                ordinary_execution_admission=False,
                pending=['complete independent diagnostic BUILD and full eight-to-nine byte admission',
                         'explicit diagnostic ordinary upload/UI schema and paired result lane',
                         'actual first save, genuine second wrapper NULL, old-file integrity and normal retry'])


def prepare(output, request):
    request = Path(request).absolute()
    check(not request.exists() and not Path(output).exists(), 'new request and candidate output required')
    value = request_value(output)
    request.parent.mkdir(parents=True, exist_ok=True)
    with request.open('x') as f: f.write(json.dumps(value,indent=2)+'\n')
    return pin(request)


def validate_request(path):
    before = pin(path); value = read(path)
    check(value.get('schema') == SCHEMA and exact(value, request_value(value['candidate_output'])) and
          pin(path) == before, 'complete diagnostic build request differs')
    return value


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--request', type=Path, required=True)
    parser.add_argument('--candidate-output', type=Path)
    args = parser.parse_args()
    if args.candidate_output:
        result = prepare(args.candidate_output,args.request)
    else:
        validate_request(args.request); result = pin(args.request)
    print(json.dumps(dict(request=result, build_executed=False, guest_executed=False)))


if __name__ == '__main__': main()
