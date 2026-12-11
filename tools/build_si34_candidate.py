#!/usr/bin/env python3
"""Rebuild one pinned offline CM-C CAS candidate through the normal Launcher.

This is a build pipeline only. It never starts a model, writes NAND, installs
Ndless, or inherits acceptance from another runtime's observations.
"""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'host'))
from phoeplatform import require_offline_build
from phoeplatform.storage import verify_binding,LEGACY_TUPLE,STANDARD_TUPLE,CM_POWER_TUPLES


def pin(path):
    p = Path(path).resolve(strict=True)
    if not p.is_file():
        raise ValueError('Not a regular input: ' + str(p))
    return {'path': str(p), 'bytes': p.stat().st_size,
            'sha256': hashlib.sha256(p.read_bytes()).hexdigest()}


def checked(record):
    if not isinstance(record, dict) or set(record) != {'path', 'bytes', 'sha256'}:
        raise ValueError('Expected exact file pin')
    if pin(record['path']) != record:
        raise ValueError('Input identity changed: ' + record['path'])
    return record['path']


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--inputs', type=Path, required=True)
    p.add_argument('--output', type=Path, required=True)
    p.add_argument('--native-return', type=Path)
    p.add_argument('--native-save', type=Path)
    p.add_argument('--native-boot-recovery', type=Path)
    p.add_argument('--log-progress', type=Path)
    p.add_argument('--boot-display', type=Path)
    p.add_argument('--cm-power', type=Path)
    p.add_argument('--python-arena', type=Path)
    p.add_argument('--native-oom-probe', type=Path)
    p.add_argument('--save-compat', type=Path)
    p.add_argument('--font-cache', type=Path)
    p.add_argument('--font-pages', type=Path)
    p.add_argument('--native-inner', type=Path)
    p.add_argument('--native-outer', type=Path)
    a = p.parse_args()
    if a.font_cache and a.font_pages:
        raise ValueError('Select one font implementation for a candidate')
    if a.log_progress and a.native_oom_probe:
        from build_si34_native_oom_probe import log_combination
        log_combination(a.native_oom_probe,a.log_progress)
    if a.boot_display and (a.native_oom_probe or not a.log_progress):
        raise ValueError('Boot display requires production log progress and excludes overlapping OOM code')
    if a.cm_power and not a.boot_display:
        raise ValueError('CM power requires the complete production display predecessor')
    source_head = subprocess.check_output(['git', '-C', str(ROOT), 'rev-parse', 'HEAD'], text=True).strip()
    dirty = subprocess.check_output(['git', '-C', str(ROOT), 'status', '--porcelain',
                                     '--untracked-files=no'], text=True)
    if dirty:
        raise ValueError('Commit tracked source changes before freezing a candidate')
    manifest_pin = pin(a.inputs)
    m = json.loads(a.inputs.read_text())
    if m.get('schema') != 'phoe-si34-offline-build-inputs/1':
        raise ValueError('Unsupported build-input manifest')
    roles = ('compiler', 'stock31_raw', 'cm24_raw', 'cm24_captured_raw',
             'platform_request', 'ordinary_proof')
    inputs = {name: checked(m[name]) for name in roles}
    platform=require_offline_build(json.loads(Path(inputs['platform_request']).read_text()),
        {k:inputs[k] for k in ('stock31_raw','cm24_raw','cm24_captured_raw')})
    if bool(a.cm_power) != (platform['qualified_tuple_id'] in CM_POWER_TUPLES):
        raise ValueError('CM power feature requires its exact separately evidenced offline tuple')
    storage=None
    if 'storage_binding' in m:
        storage=verify_binding(checked(m['storage_binding']))
        if platform['qualified_tuple_id'] not in (STANDARD_TUPLE,*CM_POWER_TUPLES) or platform['requested']['storage']!=storage['storage']:
            raise ValueError('explicit storage binding requires its exact offline platform tuple')
    elif platform['qualified_tuple_id']!=LEGACY_TUPLE:
        raise ValueError('legacy candidate requires exact physical1792 tuple; new geometry needs explicit storage binding')
    profiles = [checked(x) for x in m['physical_profiles']]
    logical = [checked(x) for x in m['logical_capsules']]
    dependencies = m['compiler_dependencies']
    for x in dependencies:
        checked(x)
    features = {name: pin(value) for name, value in
                [('native_return', a.native_return), ('native_save', a.native_save),
                 ('native_boot_recovery',a.native_boot_recovery),('log_progress',a.log_progress),('python_arena',a.python_arena),
                 ('boot_display',a.boot_display),('cm_power',a.cm_power),
                 ('native_oom_probe',a.native_oom_probe),('save_compat', a.save_compat),
                 ('font_cache', a.font_cache), ('font_pages', a.font_pages), ('native_inner', a.native_inner),
                 ('native_outer', a.native_outer)] if value}
    all_pins = [manifest_pin, *[m[x] for x in roles], *m['physical_profiles'],
                *m['logical_capsules'], *dependencies, *features.values()]
    if storage:all_pins += [storage['manifest'],*storage['inputs'].values()]
    out = a.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    stages = []
    summary = {'schema': 'phoe-si34-offline-candidate-build/1',
               'source_commit': source_head, 'source_tracked_clean': True,
               'inputs': manifest_pin, 'input_files': all_pins, 'features': features,
               'stages': stages, 'build_complete': False,
               'whole_system_accepted': False, 'normal_return_accepted': False,
               'Ndless_installation_proven': False, 'hardware_admitted': False,
               'model_executed': False, 'NAND_written': False,
               'diagnostic_only': bool(a.native_oom_probe)}
    def save():
        (out / 'CANDIDATE.json').write_text(json.dumps(summary, indent=2) + '\n')
    def stage(name, tool, args):
        command = [sys.executable, str(ROOT / 'tools' / tool), *map(str, args)]
        started = time.monotonic()
        result = subprocess.run(command, cwd=ROOT, text=True, capture_output=True)
        log = out / (name + '.log')
        log.write_text(result.stdout + result.stderr)
        stages.append({'name': name, 'command': command, 'returncode': result.returncode,
                       'seconds': time.monotonic() - started, 'log': pin(log)})
        save()
        if result.returncode:
            raise RuntimeError('Build stage failed: ' + name + '; see ' + str(log))
    save()
    stage('resident', 'build_si3_resident.py', [
        '--raw', inputs['stock31_raw'], '--compiler', inputs['compiler'],
        '--container-format', '3', '--physical', '--output', out / 'resident',
        *(['--storage-binding',storage['manifest']['path']] if storage else [])])
    capsule_args = ['--build', out / 'resident/BUILD.json', '--output', out / 'capsule']
    for value in profiles:
        capsule_args += ['--profile', value]
    for value in logical:
        capsule_args += ['--logical-capsule', value]
    for value in m.get('profile_relocations', []):
        capsule_args += ['--relocate-prefix', value]
    stage('capsule', 'publish_si3_resident_physical.py', capsule_args)
    runtime_args = ['--historical-root', ROOT, '--original-raw', inputs['cm24_raw'],
                    '--captured-raw', inputs['cm24_captured_raw'],
                    '--compiler', inputs['compiler'], '--capsule', out / 'capsule/capsule.json',
                    '--sectors', str(storage['storage']['sectors'] if storage else 15555),
                    '--outer-sectors', '59008', '--cleanup-fix',
                    '--resident-kib', '1800' if a.cm_power else '1792', '--output', out / 'runtime']
    for name, value in features.items():
        runtime_args += ['--' + name.replace('_', '-'), value['path']]
    stage('runtime', 'build_si3_runtime.py', runtime_args)
    audit = out / 'AUDIT.json'
    stage('audit', 'si34_launcher_handoff/audit_physical_v2.py', [
        '--request', inputs['platform_request'], '--runtime', out / 'runtime/runtime.json',
        '--stock31-raw', inputs['stock31_raw'], '--cm24-raw', inputs['cm24_raw'],
        '--cm24-captured-raw', inputs['cm24_captured_raw'], '--output', audit])
    payload = out / 'payload.pncz.tns'
    stage('payload', 'si34_launcher_handoff/emit_live_payload.py', [
        '--audit', audit, '--output', payload, '--receipt', out / 'PAYLOAD.json'])
    stage('launcher', 'si34_launcher_handoff/build_candidate_v2.py', [
        '--audit', audit, '--compiler', inputs['compiler'], '--payload', payload,
        '--ordinary-proof', inputs['ordinary_proof'], '--output', out / 'launcher'])
    for record in all_pins:
        checked(record)
    after = subprocess.check_output(['git', '-C', str(ROOT), 'rev-parse', 'HEAD'], text=True).strip()
    dirty = subprocess.check_output(['git', '-C', str(ROOT), 'status', '--porcelain',
                                     '--untracked-files=no'], text=True)
    if source_head != after or dirty:
        raise ValueError('Source changed during build')
    summary.update(build_complete=True, inputs_unchanged=True,
        runtime=pin(out / 'runtime/runtime.json'),
        runtime_image=pin(out / 'runtime/runtime.model.bin'),
        payload=pin(payload), launcher=pin(out / 'launcher/launcher-live-vfs-experimental.tns'),
        launcher_build=pin(out / 'launcher/BUILD.json'), audit=pin(audit))
    save()
    print(json.dumps({key: summary[key] for key in
        ('source_commit', 'build_complete', 'runtime_image', 'payload', 'launcher',
         'whole_system_accepted', 'hardware_admitted')}, indent=2))


if __name__ == '__main__':
    main()
