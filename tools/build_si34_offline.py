#!/usr/bin/env python3
"""Build the exact observed CM32 physical1792 tuple without executing a guest.

The reference capsule supplies a frozen observation set, never initial runtime
RAM. Fresh resident ELF/profile bytes are republished and packed by the existing
builders. A successful build does not inherit the old run's acceptance.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shlex
import shutil
import signal
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'host'))
sys.path.insert(0, str(ROOT / 'tools'))
from phoeplatform import PlatformError, file_pin, require_offline_build
from publish_si3_resident_physical import PinnedResolver, RAW_SHA

TUPLE = 'cm-cas-observed-si34-physical-1792-r1'
REFERENCE_CAPSULE = dict(bytes=121307,
    sha256='13250f6fd3b8269434f535cca93ddd95f8ffaa79e2fcb98046dcd5018dce6cc8')
EXPECTED = {
    'resident_elf': dict(bytes=32700,
        sha256='640826a186b11bb946f327ccf87f904aec6532fefa1956361e6ef2d5ae32d8cb'),
    'runtime': dict(bytes=24100864,
        sha256='6232b6de6e66e1af049289d90f41327b384816420507cdfb99fc273984c9bf32'),
    'model': dict(bytes=3009944,
        sha256='404d8dbee637cdabe065bee1746ede6cff253d9e6ff67aab6ed614fb9d3dfa22'),
    'initial_pages': dict(bytes=1564672,
        sha256='d12e6e9ae75b27bbdccc72c7b3309f05e27ca8522791b57915f2dd67622b338b'),
}
MAX_OUTPUT_BYTES = 60_000_000
MIN_INITIAL_FREE_BYTES = 1_395_864_372  # ceil(1.3 GiB)
MIN_REMAINING_FREE_BYTES = 1 << 30


def read_json(path):
    return json.loads(Path(path).read_text())


def write_json(path, data):
    with Path(path).open('x') as stream:
        stream.write(json.dumps(data, indent=2) + '\n')


def verify_identity(path, expected):
    actual = file_pin(path)
    if any(actual[key] != expected[key] for key in ('bytes', 'sha256')):
        raise ValueError('input identity differs: ' + str(path))
    return actual


def exact_platform(request, firmware):
    report = require_offline_build(request, firmware)
    if report['qualified_tuple_id'] != TUPLE or report['storage_backend'] != 'original-physical':
        raise PlatformError('WRONG_BUILD_TUPLE', 'this entry builds only ' + TUPLE)
    layout = report['layout']
    expected = dict(ram_base=0x10000000, ram_bytes=32 << 20, gateway_start=0x11538000,
        gateway_end=0x1153c000, resident_start=0x1153c000, resident_end=0x116fc000,
        resident_reservation_bytes=1792 << 10, cpu_instances=1)
    if any(type(layout.get(k)) is not int or layout[k] != v for k, v in expected.items()):
        raise PlatformError('BUILD_LAYOUT', 'registered layout differs from this builder contract')
    return report


def observation_inputs(capsule_path, resolver):
    """Read only the pinned profile closure required by the publisher."""
    capsule_pin = verify_identity(capsule_path, REFERENCE_CAPSULE)
    capsule = read_json(capsule_path)
    if (capsule.get('schema') != 'phoe-si3-resident-capsule/2'
        or capsule.get('container_format') != 3 or capsule.get('transaction_protocol') != 1
        or capsule.get('physical_backend') is not True or capsule.get('physical_barrier_value') != 2
        or capsule.get('complete_static_closure') is not False or capsule.get('accepted') is not False):
        raise ValueError('reference capsule scope differs')
    if {k:capsule['initial_elf'][k] for k in ('bytes', 'sha256')} != EXPECTED['resident_elf']:
        raise ValueError('reference resident ELF differs')
    if {k:capsule['image'][k] for k in ('bytes', 'sha256')} != EXPECTED['initial_pages']:
        raise ValueError('reference initial pages differ')
    profiles = []
    for record in capsule['profile_records']:
        path = resolver.resolve(record['profile'])
        profile = read_json(path)
        if profile['source_result'] != record['result']:
            raise ValueError('profile/result binding differs from frozen capsule')
        result_path = resolver.resolve(record['result'])
        result = read_json(result_path)
        resolver.resolve(profile['bitmap'])
        if not any(p['sha256'] == RAW_SHA for p in result['source_pins']):
            bound = False
            for p in result['source_pins']:
                if Path(p['path']).name == 'BUILD.json':
                    old_build = read_json(resolver.resolve(p))
                    if old_build.get('schema') == 'phoe-si3-resident-build/2' and old_build['source']['sha256'] == RAW_SHA:
                        bound = True
                        break
            if not bound:
                raise ValueError('observation has no pinned original image identity')
        profiles.append(path)
    logical = [resolver.resolve(p) for p in capsule['additional_logical_dependencies']]
    if len(profiles) != 9 or len(logical) != 1:
        raise ValueError('frozen observation set differs')
    return dict(reference=capsule_pin, profiles=profiles, logical=logical,
        original_profiles=[r['profile']['path'] for r in capsule['profile_records']],
        original_logical=[p['path'] for p in capsule['additional_logical_dependencies']],
        reference_elf=resolver.resolve(capsule['initial_elf']),
        observation_is_complete_static_closure=False)


def source_paths():
    paths = {Path(__file__).resolve(), ROOT/'host/phoeplatform/__init__.py',
        ROOT/'host/phoeplatform/catalog.json', ROOT/'evidence/model-source-import.json'}
    for name in ('build_si3_resident.py', 'publish_si3_resident_physical.py', 'verify_si3_resident.py',
                 'build_si3_runtime.py', 'si34_cm24_cleanup.py', 'build_si3_model.py'):
        paths.add(ROOT/'tools'/name)
    for directory in ('src/resident', 'src/stock_container', 'src/virtual_disk',
                      'src/si2_runtime', 'src/si3_runtime'):
        paths.update(p for p in (ROOT/directory).rglob('*') if p.is_file())
    lock = read_json(ROOT/'evidence/model-source-import.json')
    paths.update(ROOT/r['path'] for r in lock['files'])
    for name in ('physical_observe.inc', 'physical_media_check.inc', 'gateway_observe.inc'):
        paths.add(ROOT/'models/profiles/si3-resident'/name)
    for name in ('heap_observe.inc', 'sparse_flags.inc'):
        paths.add(ROOT/'models/profiles/si2-native-disk'/name)
    return sorted(paths)


def snapshot(paths):
    return [file_pin(p) for p in sorted({Path(x).resolve() for x in paths})]


def check_unchanged(before):
    changed = []
    for original in before:
        try:
            actual = file_pin(original['path'])
        except OSError as error:
            actual = {'error': str(error)}
        if actual != original:
            changed.append(dict(before=original, after=actual))
    return changed


def stage_plan(args, out, platform, observations):
    python = sys.executable
    tools = ROOT/'tools'
    relocation = [value for spec in args.relocate_prefix for value in ('--relocate-prefix', spec)]
    profiles = [value for p in observations['original_profiles'] for value in ('--profile', str(p))]
    logical = [value for p in observations['original_logical'] for value in ('--logical-capsule', str(p))]
    return [
        ('resident', [python, str(tools/'build_si3_resident.py'), '--raw', str(args.stock31_raw),
            '--compiler', str(args.arm_compiler), '--container-format', '3', '--physical', '--output', str(out/'resident')]),
        ('capsule', [python, str(tools/'publish_si3_resident_physical.py'), '--build', str(out/'resident/BUILD.json'),
            *profiles, *logical, *relocation, '--output', str(out/'capsule')]),
        ('runtime', [python, str(tools/'build_si3_runtime.py'), '--historical-root', str(ROOT),
            '--original-raw', str(args.cm24_raw), '--captured-raw', str(args.cm24_captured_raw),
            '--compiler', str(args.arm_compiler), '--capsule', str(out/'capsule/capsule.json'),
            '--sectors', '15555', '--outer-sectors', '59008', '--cleanup-fix',
            '--resident-kib', str(platform['layout']['resident_reservation_bytes']//1024), '--output', str(out/'runtime')]),
        ('model', [python, str(tools/'build_si3_model.py'), '--physical-backend', '--sparse-host-flags',
            *(['--reproducible'] if args.reproducible else []), '--output', str(out/'model')]),
    ]


def run_stage(name, command, out, timeout=1200):
    log_path = out/(name+'.log')
    start = time.monotonic()
    timed_out = False
    with log_path.open('xb') as log:
        process = subprocess.Popen(command, cwd=ROOT, stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
        try:
            returncode = process.wait(timeout=timeout)
        except (subprocess.TimeoutExpired, KeyboardInterrupt):
            timed_out = True
            os.killpg(process.pid, signal.SIGTERM)
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait()
            returncode = process.returncode
    return dict(name=name, command=command, returncode=returncode, timed_out=timed_out,
        elapsed_seconds=time.monotonic()-start, log=file_pin(log_path))


def output_bytes(out):
    return sum(p.stat().st_size for p in out.rglob('*') if p.is_file())


def artifact_comparison(path, expected):
    actual = file_pin(path)
    return dict(actual=actual, expected=dict(expected),
        bytes_equal=actual['bytes']==expected['bytes'], sha256_equal=actual['sha256']==expected['sha256'])


def elf_difference(actual_path, reference_path):
    """Read ELF sections only; never load or execute either binary."""
    from elftools.elf.elffile import ELFFile
    def inspect(path):
        with Path(path).open('rb') as stream:
            elf = ELFFile(stream)
            sections = {s.name:dict(bytes=s['sh_size'], flags=s['sh_flags'],
                sha256=hashlib.sha256(s.data()).hexdigest()) for s in elf.iter_sections()}
            loads = [dict(va=s['p_vaddr'], filesz=s['p_filesz'], memsz=s['p_memsz'], flags=s['p_flags'],
                sha256=hashlib.sha256(s.data()).hexdigest()) for s in elf.iter_segments() if s['p_type']=='PT_LOAD']
        return sections, loads
    actual, a_loads = inspect(actual_path)
    reference, r_loads = inspect(reference_path)
    names=sorted(set(actual)|set(reference))
    changed=[n for n in names if actual.get(n)!=reference.get(n)]
    execute=[n for n in names if (actual.get(n,{}).get('flags',0)|reference.get(n,{}).get('flags',0))&4]
    return dict(reference=file_pin(reference_path), PT_LOAD_identity_equal=a_loads==r_loads,
        executable_sections_bytes_equal=all(n not in changed for n in execute),
        changed_allocated_sections=[n for n in changed if (actual.get(n,{}).get('flags',0)|reference.get(n,{}).get('flags',0))&2],
        changed_sections=[dict(name=n, actual=actual.get(n), reference=reference.get(n)) for n in changed],
        byte_comparison_is_not_semantic_or_functional_acceptance=True,
        non_load_differences_do_not_override_whole_file_failure=True)


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--request', type=Path, required=True)
    for role in ('stock31-raw', 'cm24-raw', 'cm24-captured-raw', 'arm-compiler'):
        parser.add_argument('--'+role, type=Path, required=True)
    parser.add_argument('--reference-capsule', type=Path,
        default=ROOT/'evidence/si34-resident/physical-flush-resident-r1/capsule.json')
    parser.add_argument('--reference-model', type=Path,
        help='optional exact404d binary for read-only ELF mismatch localization')
    parser.add_argument('--relocate-prefix', action='append', default=[], metavar='OLD=NEW')
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--plan-only', action='store_true', help='verify inputs and emit commands; execute no compiler or model')
    parser.add_argument('--reproducible', action='store_true',
        help='request model debug-path mapping; old strict hash comparisons remain unchanged')
    return parser.parse_args(argv)


def build(args):
    out = args.output.resolve()
    # Never write a failure receipt into an existing candidate directory.
    out.mkdir(parents=True, exist_ok=False)
    report = dict(schema='si34-offline-final-build/1', status='FAIL', build_completed=False,
        byte_identity_passed=False, stage_acceptance=False, complete_system_acceptance=False,
        complete_static_closure=False, physical_execution_allowed=False, guest_executed=False,
        model_executed=False, installation_performed=False, mirrored_draft_used=False,
        lower_barrier_qualified=False, transaction_protocol=1, stages=[], artifacts={},
        maximum_output_bytes=MAX_OUTPUT_BYTES, directory=str(out))
    report['reproducible_mode_requested'] = args.reproducible
    report['single_build_does_not_establish_reproducibility'] = True
    report['identity_scope'] = ('Explicitly enumerated firmware, observation inputs, source and command executable bytes; '
        'compiler wrapper identity is not a complete transitive toolchain/library closure proof.')
    before = []
    try:
        resolver = PinnedResolver(args.relocate_prefix)
        firmware = dict(stock31_raw=args.stock31_raw, cm24_raw=args.cm24_raw, cm24_captured_raw=args.cm24_captured_raw)
        for name in (*firmware, 'arm_compiler', 'request', 'reference_capsule'):
            setattr(args, name, Path(getattr(args, name)).resolve(strict=True))
        firmware = {name:getattr(args,name) for name in firmware}
        platform = exact_platform(read_json(args.request), firmware)
        observations = observation_inputs(args.reference_capsule, resolver)
        if args.reference_model:
            args.reference_model = args.reference_model.resolve(strict=True)
            verify_identity(args.reference_model, EXPECTED['model'])
        watched = source_paths()+list(firmware.values())+[args.request, args.reference_capsule, args.arm_compiler]
        watched += [Path(x['path']) for x in platform['evidence_files']]
        watched += [Path(x['resolved_pin']['path']) for x in resolver.records]
        if args.reference_model:watched.append(args.reference_model)
        host_commands = {}
        for role, command in (('make', 'make'), ('CC', os.environ.get('CC','cc')), ('CXX', os.environ.get('CXX','g++'))):
            parts=shlex.split(command)
            executable=shutil.which(parts[0]) if parts else None
            if not executable:raise ValueError('host build command unavailable: '+role)
            host_commands[role]=dict(command=command, executable=file_pin(executable))
            watched.append(Path(executable))
        watched.append(Path(sys.executable))
        before = snapshot(watched)
        by_path = {p['path']:p for p in before}
        expected_inputs = list(platform['input_files'].values())+platform['evidence_files']
        expected_inputs += [observations['reference']]+[r['resolved_pin'] for r in resolver.records]
        if any(by_path[record['path']] != record for record in expected_inputs):
            raise ValueError('input changed between admission and source snapshot')
        plan = stage_plan(args, out, platform, observations)
        report.update(platform=platform, immutable_input_resolution=resolver.records,
            compiler=file_pin(args.arm_compiler), python=file_pin(sys.executable), host_commands=host_commands,
            expected_artifacts=EXPECTED, reference_capsule=observations['reference'],
            profile_count=len(observations['profiles']), additional_logical_capsules=len(observations['logical']),
            commands=[dict(stage=name,argv=command) for name,command in plan])
        write_json(out/'INPUTS-BEFORE.json', before)
        write_json(out/'PLAN.json', report)
        if args.plan_only:
            report['status'] = 'PLAN_READY'
        else:
            free = shutil.disk_usage(out).free
            report['initial_free_bytes'] = free
            if free < MIN_INITIAL_FREE_BYTES:
                raise ValueError('fresh build requires at least1.3GiB free before its <=60MB output budget')
            for name, command in plan:
                if shutil.disk_usage(out).free < MIN_REMAINING_FREE_BYTES+MAX_OUTPUT_BYTES-output_bytes(out):
                    raise ValueError('reserved free-space floor reached before '+name)
                print(json.dumps(dict(stage=name,state='building')), flush=True)
                stage = run_stage(name, command, out)
                report['stages'].append(stage)
                write_json(out/(name+'-STAGE.json'), stage)
                if stage['returncode'] != 0 or stage['timed_out']:
                    raise RuntimeError('build stage failed: '+name)
                if output_bytes(out) > MAX_OUTPUT_BYTES:
                    raise ValueError('output budget exceeded after '+name)
            outputs = dict(resident_elf=out/'resident/resident31.elf', initial_pages=out/'capsule/pages.bin',
                runtime=out/'runtime/runtime.model.bin', model=out/'model/headless-usb-pmu-pl022-v2/phoe-harness')
            report['artifacts'] = {role:artifact_comparison(path,EXPECTED[role]) for role,path in outputs.items()}
            for role, reference in [('resident_elf', observations['reference_elf']), ('model', args.reference_model)]:
                if reference and not report['artifacts'][role]['sha256_equal']:
                    report['artifacts'][role]['elf_difference'] = elf_difference(outputs[role], reference)
            runtime = read_json(out/'runtime/runtime.json')
            if (runtime['resident_reservation_kib'] != 1792 or runtime['reserved_start'] != platform['layout']['resident_start']
                or runtime['reserved_end'] != platform['layout']['resident_end'] or runtime['complete_static_closure'] is not False
                or runtime['lower_barrier_qualified'] is not False or runtime['physical_barrier_value'] != 2):
                raise ValueError('fresh runtime metadata differs from admitted layout/scope')
            report['build_completed'] = True
            report['byte_identity_passed'] = all(x['bytes_equal'] and x['sha256_equal'] for x in report['artifacts'].values())
            report['status'] = 'PASS' if report['byte_identity_passed'] else 'FAIL'
            if not report['byte_identity_passed']:report['error'] = 'Fresh output bytes differ from pinned reference; old functional acceptance is not inherited.'
    except (Exception, KeyboardInterrupt) as error:
        report['error'] = str(error)
        report['error_type'] = type(error).__name__
        report['status'] = 'FAIL'
    finally:
        changed = check_unchanged(before)
        report['input_or_source_changes'] = changed
        report['input_and_source_bytes_unchanged'] = not changed if before else None
        if changed:
            report['status'] = 'FAIL'
            report['byte_identity_passed'] = False
            report['error'] = 'Input or source identity changed during build.'
        report['output_bytes_before_final_report'] = output_bytes(out)
        report['final_free_bytes'] = shutil.disk_usage(out).free
        write_json(out/'RESULT.json', report)
    print(json.dumps(dict(status=report['status'],result=str(out/'RESULT.json'),
        build_completed=report['build_completed'],byte_identity_passed=report['byte_identity_passed'],stage_acceptance=False)))
    return 0 if report['status'] in ('PASS','PLAN_READY') else 1


def main(argv=None):
    args = parse_args(argv)
    try:
        return build(args)
    except FileExistsError as error:
        print(json.dumps(dict(status='FAIL',error=str(error),existing_output_not_modified=True)),file=sys.stderr)
        return 2
    except OSError as error:
        print(json.dumps(dict(status='FAIL',error=str(error),failure_receipt_may_be_incomplete=True)),file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
