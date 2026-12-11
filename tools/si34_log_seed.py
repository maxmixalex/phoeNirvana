#!/usr/bin/env python3
"""Prove and apply an empty LOGFS seed to a new, verified Standard host volume.

Original ARM VFS/REL/LFTL/LOGFS code performs the component operations. The
single-task fixture and fixed RTC MMIO input are explicit model dependencies.
This command does not authorize hardware launch or claim a faster ordinary boot.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'host'))
from phoeplatform.storage import checked, pin, require, verify_binding
from phoedisk import VirtualDisk
from lean.resource_profiles import import_specs as legacy_import_specs, regular_bytes
from si34_manage import Source, native_tool, inspect

SEED_BYTES = 2 << 20
SEED_SHA = '4bda3a28f4ffe603c0ec1258c0034d65a1a0d35ab7bd523a834608adabf03cc5'
RAW_SHA = '84fc9beb8e60ed643109bb264c8a538dc056142d425f3bf304d4919e5e3640bc'
J4_SHA = 'a5acac25926f27f8ea01aab2ad941a9d5f09d5dbc05e219f4065c8b322cb9139'
ADAPTER_SHA = '87092f8485d8fcf2cae9120c96ebd5ced4726d2351d06346b77cfc047c543ee5'
LEGACY_LOG_SHA = 'bfd719a86ff55a7b22cb0fa12dea6b05855a00a398358b9b47a82c1b2ec729d0'
RTC_MODEL_SHA = '6999a6cc0832f6a91bc0f9acf2e99b074a5a1b39c8a194a66e46c4b2fb02f03e'
PAYLOAD = b'phoeNirvana original LOGFS persistence component\n'+bytes(range(256))*4
SCOPE = 'Original ARM filesystem components with explicit single-task OS fixture and fixed RTC MMIO input; no whole-system, UI or physical-device qualification.'
SOURCE_SCHEMAS = ('si34-offline-storage-binding/1', 'si34-offline-storage-binding/2')


def save(path, value):
    with Path(path).open('x') as file:
        json.dump(value, file, indent=2, sort_keys=True)
        file.write('\n')
        file.flush()
        os.fsync(file.fileno())


def new_directory(path):
    path = Path(path).absolute()
    require(not any(p.is_symlink() for p in (path, *path.parents)), 'unmapped output path required')
    path.mkdir(mode=0o700, parents=False, exist_ok=False)
    return path


def copy_new(source, destination):
    """Copy a pinned regular input into a separate exclusively created file."""
    with Source(source) as file:
        before = file.pin()
        with Path(destination).open('xb') as output:
            at = 0
            while block := os.pread(file.fd, 1 << 20, at):
                output.write(block)
                at += len(block)
            output.flush()
            os.fsync(output.fileno())
        file.verify(before)
    copied = pin(destination)
    require((copied['bytes'], copied['sha256']) == (before['bytes'], before['sha256']), 'copy differs')
    require(not os.path.samefile(source, destination), 'independent logical volume required')
    return copied


def check_seed(record):
    path = checked(record)
    require(record['bytes'] == SEED_BYTES and record['sha256'] == SEED_SHA and
            path.read_bytes() == b'\xff'*SEED_BYTES, 'exact native empty LOGFS seed required')
    return path


def resources(profile):
    from lean.python_library_profiles import PYTHON_SCHEMA, import_specs as library_import_specs
    header = json.loads(regular_bytes(profile, 2 << 20))
    import_specs = library_import_specs if header.get('schema') == PYTHON_SCHEMA else legacy_import_specs
    if header.get('schema') == 'phoe-resource-profile/5-python-libraries-samples-off':
        from lean.python_samples_off_profiles import import_specs
    return [dict(path=str(row['target']), bytes=row['bytes'], sha256=row['sha256'])
            for row in import_specs(profile)]


def check_sources(inputs, *, source_relocation=None):
    roles = {'raw', 'j4', 'adapter', 'legacy_log_source', 'rtc_model_source',
             'worker', 'rtc_support', 'manager', 'logical_backend'}
    if source_relocation is None:
        roles.add('resource_manifest_admission')
    require(type(inputs) is dict and set(inputs) == roles, 'seed source closure')
    if source_relocation is not None:
        from si34_source_evidence_mapping import SourceEvidenceMapping, SEED_ROLES
        require(type(source_relocation) is SourceEvidenceMapping and source_relocation.repo == ROOT,
                'explicit seed source mapping for this tree required')
    for key,row in inputs.items():
        if source_relocation is not None and key in SEED_ROLES:
            source_relocation.seed_path(key,row)
        else:
            checked(row)
    require(inputs['raw']['sha256'] == RAW_SHA and inputs['j4']['sha256'] == J4_SHA and
            inputs['adapter']['sha256'] == ADAPTER_SHA, 'original ARM inputs differ')
    require(inputs['legacy_log_source']['bytes'] == 5514 and
            inputs['legacy_log_source']['sha256'] == LEGACY_LOG_SHA, 'retained LOGFS adapter source differs')
    require(inputs['rtc_model_source']['sha256'] == RTC_MODEL_SHA, 'retained RTC model source differs')
    implementations = [('worker', ROOT/'tools/si34_log_seed_worker.py'),
                      ('rtc_support', ROOT/'tools/si34_log_seed_rtc.py'),
                      ('manager', Path(__file__)), ('logical_backend', ROOT/'host/phoedisk/store.py')]
    if source_relocation is None:
        implementations.append(('resource_manifest_admission', ROOT/'tools/si34_log_resource_manifest.py'))
    for key, path in implementations:
        if source_relocation is None:
            require(inputs[key] == pin(path), 'seed implementation changed: '+key)
        else:
            source_relocation.seed_path(key,inputs[key])
    if source_relocation is not None: source_relocation.finish()


def phase_record(directory):
    return {name: pin(directory/filename) for name, filename in
            [('result', 'RESULT.json'), ('backing', 'phoe-log.bin'),
             ('calls', 'call-journal.jsonl'), ('trace', 'logical-trace.jsonl.gz')]}


def verify_phase(row, phase, inputs, manifest, *, source_relocation=None):
    require(set(row) == {'result', 'backing', 'calls', 'trace'}, 'native phase artifact closure')
    for item in row.values():
        checked(item)
    result = json.loads(checked(row['result']).read_text())
    require(result['schema'] == 'si34-native-log-seed-phase/1' and result['pass'] is True and
            result['log_phase'] == phase and result['fresh_ARM_instance'] is True and
            result['model_only'] is True and result['no_physical_base'] is True and
            result['full_guest_boot_passed'] is False and result['UI_resource_load_passed'] is False and
            result['raw_unchanged'] is True and result['normal_close_complete'] is True and
            result['RTC_original_init_completed'] is True and result['RTC_original_close_completed'] is True and
            not result['invalid'] and result['error'] is None and not result.get('fatal_error'),
            'successful fresh original ARM log phase required')
    require(result['worker_source'] == inputs['worker'] and result['script'] == inputs['worker'] and
            result['RTC_support_source'] == inputs['rtc_support'] and
            result['original_inputs'] == [inputs[k] for k in ('raw', 'j4', 'adapter')] and
            result['resource_manifest'] == manifest, 'native phase input identities differ')
    if source_relocation is None:
        from si34_log_resource_manifest import load_manifest
        expected, admission = load_manifest(checked(manifest), phase)
        require(result.get('resource_admission') == admission and result.get('resource_manifest_unchanged') is True and
                result.get('resource_manifest_admission_source') == inputs.get('resource_manifest_admission') and
                inputs.get('resource_manifest_admission') == pin(ROOT/'tools/si34_log_resource_manifest.py'),
                'pre-native resource manifest admission differs')
    else:
        # Only a bound exact historical nine-source proof uses its original receipt contract.
        check_sources(inputs, source_relocation=source_relocation)
        require(not {'resource_admission', 'resource_manifest_unchanged',
                     'resource_manifest_admission_source'} & set(result),
                'historical native phase cannot acquire new admission fields')
        expected = json.loads(checked(manifest).read_text())
    require(result['resource_files'] == [dict(item, all_bytes_equal=True) for item in expected],
            'complete original resource byte readback required')
    calls = [json.loads(line) for line in checked(row['calls']).read_text().splitlines()]
    require(calls == result['calls'] and calls and all(c['completed'] is True and
            c['ABI_preserved'] is True and c['mode'] == 16 and c['error'] is None for c in calls),
            'native ARM call journal differs')
    require(result['backing_file']['bytes'] == row['backing']['bytes'] == SEED_BYTES and
            result['backing_file']['sha256'] == row['backing']['sha256'] and
            result['original_log_counts'].get('LOGFS_mount') == 1 and
            result['original_log_counts'].get('adapter_close') == 1 and
            result['original_log_counts'].get('LFTL_open') == 1 and
            result['after_mount']['prepared'] == 1 and result['after_mount']['created'] == 0,
            'original LFTL/LOGFS mount, complete close and backing readback required')
    require(result['logical_volume'] == result['logical_volume_after']['path'], 'phase logical volume path')
    checked(result['logical_volume_after'])
    readonly = phase in ('empty-reopen', 'written-reopen')
    require(result['read_only'] is readonly, 'native phase read-only mode differs')
    if readonly:
        require(result['logical_volume_before'] == result['logical_volume_after'] and
                result['media_before'] == result['media_after'] and
                result['generation_before'] == result['generation_after'] and
                result['transport'].get('2', 0) == result['transport'].get('4', 0) == 0,
                'read-only reopen wrote or discarded data')
    if phase == 'empty-create':
        require(result['logical_volume_before'] is None and result['after_prepare']['created'] == 1 and
                result['original_log_counts'].get('LOGFS_format') == 1 and
                result['original_log_counts'].get('LOGFS_format_return') == 1,
                'original native empty LOGFS formatting required')
    else:
        require(result['after_prepare']['created'] == 0 and
                result['original_log_counts'].get('LOGFS_format', 0) == 0,
                'existing seed must mount without formatting')
    written = phase in ('write', 'written-reopen')
    inventory = [dict(name='seed_probe.txt', bytes=len(PAYLOAD), attributes=0)] if written else []
    require(result['log_inventory_after'] == inventory, 'native log inventory differs')
    if written:
        require(result['log_payload'] == dict(bytes=len(PAYLOAD), sha256=hashlib.sha256(PAYLOAD).hexdigest(),
                                            all_bytes_equal=True), 'native log payload readback differs')
    else:
        check_seed(row['backing'])
        require(result['backing_file']['all_ff'] is True, 'empty native backing differs')
    return result


def verify_seed_proof(path, *, source_relocation=None):
    before = pin(path)
    record = json.loads(Path(path).read_text())
    require(record['schema'] == 'si34-log-seed-proof/1' and record['passed'] is True and
            record['physical_execution'] is False and record['ordinary_boot_speedup_measured'] is False,
            'native seed proof schema/limits')
    if source_relocation is None:
        check_sources(record['inputs'])
    else:
        from si34_source_evidence_mapping import SourceEvidenceMapping
        require(type(source_relocation) is SourceEvidenceMapping and source_relocation.repo == ROOT,
                'explicit seed source mapping for this tree required')
        source_relocation.bind_seed(record,before,record['inputs'],ROOT)
        check_sources(record['inputs'],source_relocation=source_relocation)
    require(json.loads(checked(record['resource_manifest']).read_text()) == [], 'proof must use isolated empty volume')
    check_seed(record['seed'])
    require(set(record['phases']) == {'empty-create', 'empty-reopen', 'write', 'written-reopen'},
            'all native seed phases required')
    rows = {name: verify_phase(value, name, record['inputs'], record['resource_manifest'],
                              source_relocation=source_relocation)
            for name, value in record['phases'].items()}
    create, reopen, write, written = (rows[k] for k in ('empty-create', 'empty-reopen', 'write', 'written-reopen'))
    require(record['seed'] == record['phases']['empty-create']['backing'] and
            create['media_after'] == reopen['media_before'] == write['media_before'] and
            write['media_after'] == written['media_before'] and
            write['logical_volume_after'] == written['logical_volume_after'] and
            create['logical_volume_after'] == reopen['logical_volume_after'] and
            create['logical_volume'] != write['logical_volume'], 'isolated native phase state lineage')
    require(write['RTC_epoch_input'] != written['RTC_epoch_input'] and write['RTC_original_requests'] and
            write['original_log_counts'].get('record_time_return') == 1 and
            any(item['op'] == 'read' and item['offset'] == 0 for item in write['RTC_mmio']) and
            record['phases']['write']['backing']['sha256'] == record['phases']['written-reopen']['backing']['sha256'] and
            record['phases']['write']['backing']['sha256'] != SEED_SHA and
            write['transport'].get('2', 0) > 0,
            'actual native RTC-backed LOGFS write and changed-epoch durable reopen required')
    require(pin(path) == before, 'seed proof changed during verification')
    if source_relocation is not None: source_relocation.finish()
    return record


def run_phase(args, output, name, volume, manifest, *, sectors=8192, seed=None, uuid=None, epoch=None):
    command = [sys.executable, str(ROOT/'tools/si34_log_seed_worker.py'),
               '--raw', str(args.raw), '--j4', str(args.j4), '--elf', str(args.elf),
               '--python-deps', str(args.python_deps), '--logical-volume', str(volume),
               '--resource-manifest', str(manifest), '--sectors', str(sectors),
               '--rtc-epoch', str(args.rtc_epoch if epoch is None else epoch),
               '--log-phase', name, '--output', str(output/name), '--run-dir', str(output/(name+'-run'))]
    if name == 'empty-create': command.append('--create')
    if name in ('empty-reopen', 'written-reopen'): command.append('--readonly')
    if seed is not None: command += ['--seed', str(seed)]
    if uuid is not None: command += ['--uuid', uuid]
    with (output/(name+'.log')).open('x') as log:
        process = subprocess.run(command, stdout=log, stderr=subprocess.STDOUT, timeout=120)
    require(process.returncode == 0, 'native phase failed; inspect '+str(output/(name+'.log')))
    return phase_record(output/name)


def proof_sources(args):
    paths = dict(raw=args.raw, j4=args.j4, adapter=args.elf,
                 legacy_log_source=args.legacy_log_source, rtc_model_source=args.rtc_model_source,
                 worker=ROOT/'tools/si34_log_seed_worker.py', rtc_support=ROOT/'tools/si34_log_seed_rtc.py',
                 manager=Path(__file__), logical_backend=ROOT/'host/phoedisk/store.py',
                 resource_manifest_admission=ROOT/'tools/si34_log_resource_manifest.py')
    result = {key: pin(path) for key, path in paths.items()}
    check_sources(result)
    return result


def prove(args):
    inputs = proof_sources(args)
    output = new_directory(args.output)
    manifest = output/'RESOURCE-FILES.json'
    save(manifest, [])
    empty, written = output/'empty.sqlite', output/'written.sqlite'
    phases = {}
    for name in ('empty-create', 'empty-reopen'):
        phases[name] = run_phase(args, output, name, empty, manifest)
    copy_new(empty, written)
    for name in ('write', 'written-reopen'):
        phases[name] = run_phase(args, output, name, written, manifest,
                                 epoch=args.rtc_epoch+(86400 if name == 'written-reopen' else 0))
    record = dict(schema='si34-log-seed-proof/1', passed=True, inputs=inputs,
                  resource_manifest=pin(manifest), phases=phases, seed=phases['empty-create']['backing'],
                  physical_execution=False, ordinary_boot_speedup_measured=False, scope=SCOPE)
    save(output/'SEED-PROOF.json', record)
    verify_seed_proof(output/'SEED-PROOF.json')
    return dict(proof=pin(output/'SEED-PROOF.json'), seed=record['seed'], passed=True)


def fresh_binding(path, *, source_relocation=None):
    require(json.loads(Path(path).read_text()).get('schema') in SOURCE_SCHEMAS,
            'only a fresh unseeded Standard binding may receive a seed')
    result = (verify_binding(path,source_relocation=source_relocation)
              if source_relocation is not None else verify_binding(path))
    require(result['storage']['profile'] == 'Standard', 'fresh Standard profile required')
    return result


def verify_application(path, *, source_relocation=None):
    before = pin(path)
    record = json.loads(Path(path).read_text())
    require(record['schema'] == 'si34-log-seed-application/1' and record['passed'] is True and
            record['physical_execution'] is False and record['ordinary_boot_speedup_measured'] is False and
            record['original_inputs_unchanged'] is True, 'seed application schema/limits')
    if source_relocation is None:
        source = fresh_binding(checked(record['source_binding']))
        proof = verify_seed_proof(checked(record['seed_proof']))
    else:
        source = fresh_binding(checked(record['source_binding']),source_relocation=source_relocation)
        proof = verify_seed_proof(checked(record['seed_proof']),source_relocation=source_relocation)
    require(record['resource_profile'] == source['inputs']['resource_profile'] and
            record['seed'] == proof['seed'], 'seed/profile provenance differs')
    expected = resources(checked(record['resource_profile']))
    require(json.loads(checked(record['resource_manifest']).read_text()) == expected,
            'complete original resource manifest required')
    require(set(record['phases']) == {'seed-import', 'empty-reopen'}, 'seed apply/reopen phases required')
    apply, reopen = (verify_phase(record['phases'][name], name, proof['inputs'], record['resource_manifest'],
                                  source_relocation=source_relocation)
                     for name in ('seed-import', 'empty-reopen'))
    require(apply['seed_absence_proven'] is True and apply['seed_imported'] is True and
            apply['seed_input'] == proof['seed'] and apply['media_before'] == source['logical_state'] and
            apply['media_after'] == reopen['media_before'] == record['final_state'] and
            apply['logical_volume_after'] == reopen['logical_volume_after'] == record['logical_volume'] and
            apply['logical_volume_before'] == record['copied_fresh_volume'] and
            apply['logical_volume_before']['sha256'] == source['inputs']['logical_volume']['sha256'] and
            apply['logical_volume_before']['bytes'] == source['inputs']['logical_volume']['bytes'] and
            apply['logical_volume_before']['path'] != source['inputs']['logical_volume']['path'],
            'verified fresh independent volume and complete native application lineage required')
    require(pin(path) == before, 'seed application changed')
    if source_relocation is not None: source_relocation.finish()
    return record, source


def build_container(volume, path, sectors, uuid):
    with tempfile.TemporaryDirectory(prefix='log-seed-export-', dir=path.parent) as temporary:
        raw = Path(temporary)/'logical.raw'
        h = hashlib.sha256()
        with VirtualDisk(volume, readonly=True, sectors=sectors) as disk, raw.open('xb') as output:
            before = disk.state()
            for lba in range(0, sectors, 4):
                block = disk.read(lba, min(4, sectors-lba))
                output.write(block)
                h.update(block)
            require(disk.state() == before, 'logical export changed source state')
        with native_tool() as (tool, tool_proof):
            process = subprocess.run([str(tool), 'create', str(path), str(sectors), uuid, str(raw)],
                                     check=True, capture_output=True, text=True, timeout=120)
        native = json.loads(process.stdout)
    verification = inspect(path, uuid)['verification']
    require(verification['logical_data'] == dict(bytes=sectors*2048, sha256=h.hexdigest()) and
            not verification['replay_changes_captured_bytes'], 'native container exact logical bytes differ')
    return dict(native_creation=native, native_tool=tool_proof, verification=verification)


def apply_seed(args):
    source = fresh_binding(args.binding)
    proof = verify_seed_proof(args.proof)
    # The applying worker uses exactly the proven firmware and adapter closure.
    for attribute, key in [('raw', 'raw'), ('j4', 'j4'), ('elf', 'adapter')]:
        setattr(args, attribute, checked(proof['inputs'][key]))
    output = new_directory(args.output)
    volume, manifest = output/'resources.sqlite', output/'RESOURCE-FILES.json'
    copied = copy_new(checked(source['inputs']['logical_volume']), volume)
    save(manifest, resources(checked(source['inputs']['resource_profile'])))
    phases = {}
    for name in ('seed-import', 'empty-reopen'):
        phases[name] = run_phase(args, output, name, volume, manifest,
            sectors=source['storage']['sectors'], uuid=source['logical_state']['uuid'],
            seed=checked(proof['seed']) if name == 'seed-import' else None,
            epoch=args.rtc_epoch+(86400 if name == 'empty-reopen' else 0))
    final = json.loads(checked(phases['empty-reopen']['result']).read_text())
    record = dict(schema='si34-log-seed-application/1', passed=True,
        source_binding=source['manifest'], seed_proof=pin(args.proof), seed=proof['seed'],
        resource_profile=source['inputs']['resource_profile'], resource_manifest=pin(manifest),
        copied_fresh_volume=copied, logical_volume=pin(volume), final_state=final['media_after'],
        phases=phases, original_inputs_unchanged=True, physical_execution=False,
        ordinary_boot_speedup_measured=False, scope=SCOPE)
    application = output/'SEED-APPLICATION.json'
    save(application, record)
    verify_application(application)
    build = build_container(volume, output/'phoe-os.pnsc', source['storage']['sectors'], source['storage']['uuid'])
    from phoeplatform.storage import create_seeded_binding
    binding = create_seeded_binding(output/'phoe-os.pnsc', checked(source['inputs']['resource_profile']), volume, application)
    save(output/'STORAGE-BINDING.json', binding)
    verified = verify_binding(output/'STORAGE-BINDING.json')
    build.update(binding=pin(output/'STORAGE-BINDING.json'), application=pin(application),
                 container=pin(output/'phoe-os.pnsc'), storage=verified['storage'], scope=SCOPE)
    save(output/'BUILD.json', build)
    return dict(binding=build['binding'], container=build['container'], storage=verified['storage'], passed=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    prove_parser = commands.add_parser('prove', help='run fresh native format, reopen, write and durable reopen')
    for flag in ('raw', 'j4', 'elf', 'legacy-log-source', 'rtc-model-source'):
        prove_parser.add_argument('--'+flag, type=Path, required=True)
    apply_parser = commands.add_parser('apply', help='seed a new independent copy of a verified fresh Standard volume')
    apply_parser.add_argument('--binding', type=Path, required=True)
    apply_parser.add_argument('--proof', type=Path, required=True)
    for subparser in (prove_parser, apply_parser):
        subparser.add_argument('--python-deps', type=Path, required=True)
        subparser.add_argument('--output', type=Path, required=True)
        subparser.add_argument('--rtc-epoch', type=int, default=1700000000)
    verify_parser = commands.add_parser('verify', help='verify a seed proof, application or seeded binding')
    verify_parser.add_argument('path', type=Path)
    args = parser.parse_args()
    if args.command == 'prove': result = prove(args)
    elif args.command == 'apply': result = apply_seed(args)
    else:
        schema = json.loads(args.path.read_text()).get('schema')
        if schema == 'si34-log-seed-proof/1': verify_seed_proof(args.path)
        elif schema == 'si34-log-seed-application/1': verify_application(args.path)
        else: verify_binding(args.path)
        result = dict(passed=True, verified=pin(args.path))
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == '__main__':
    main()
