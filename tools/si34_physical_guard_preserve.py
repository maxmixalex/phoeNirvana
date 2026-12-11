#!/usr/bin/env python3
"""Prepare a lossless physical saveguard checkpoint selection and media graph.

No model, compiler, archive compression, raw output, or cleanup is performed.
Historical Graph states retain their original bundles and exact identities.
"""
import argparse
import copy
import hashlib
import json
from pathlib import Path
import shutil


def require(ok, message):
    if not ok:
        raise ValueError(message)


def pin(path):
    path = Path(path)
    before = path.stat()
    h = hashlib.sha256()
    with path.open('rb') as stream:
        for data in iter(lambda: stream.read(1048576), b''):
            h.update(data)
    after = path.stat()
    require((before.st_ino, before.st_size, before.st_mtime_ns) ==
            (after.st_ino, after.st_size, after.st_mtime_ns), 'input changed')
    return dict(path=str(path), bytes=after.st_size, sha256=h.hexdigest())


def same(a, b):
    return all(a[k] == b[k] for k in ('bytes', 'sha256'))


def save(path, value):
    path.write_text(json.dumps(value, indent=2) + '\n')


def relabel(value):
    if isinstance(value, dict):
        return {k: ('graph' if k == 'bundle' and v == 'current' else relabel(v))
                for k, v in value.items()}
    if isinstance(value, list):
        return [relabel(v) for v in value]
    return value


def prepare(root, out):
    require(not out.exists(), 'output already exists')
    prior = root / 'checkpoints/si34-graph-inventory-preservation-r1'
    original_graph = json.loads((prior / 'MEDIA-GRAPH.json').read_text())
    manifest = json.loads((prior / 'EVIDENCE-MANIFEST.json').read_text())
    row = next(x for x in manifest['files'] if x['path'] == 'MEDIA-GRAPH.json')
    require(same(pin(prior / 'MEDIA-GRAPH.json'), row), 'saved Graph manifest differs')
    receipt = json.loads((prior / 'PERSISTENCE-RECEIPT.json').read_text())
    archive = next(x for x in receipt['saved_files'] if x['path'].endswith('.tar.xz'))
    require(archive['status'] == 'succeeded' and archive['xattrs_verified'], 'Graph not saved')
    out.mkdir(parents=True)
    plan, sources, source_hashes = {}, {}, {}

    def add(path, logical, classification, expected=None):
        path = Path(path).resolve(strict=True)
        actual = pin(path)
        require(expected is None or same(actual, expected), 'pinned source differs: ' + str(path))
        require(logical not in plan or plan[logical]['source'] == str(path), 'logical path collision')
        plan[logical] = dict(source=str(path), path=logical, classification=classification)
        sources[logical] = str(path)
        source_hashes[logical] = actual
        return dict(bundle='current', path=logical, bytes=actual['bytes'], sha256=actual['sha256'])

    work = root / 'pressure-work/save-guard-physical-1792-r1'
    build = root / 'build/runtime-si34-physical-save-guard-1792-r1'
    names = ['fresh-normal-create', 'normal-create-from-home', 'fresh-read-execute']
    omitted = []
    for directory, prefix in [(work, 'physical-guard'), (build, 'runtime'),
                              (root / 'build/save-guard-r1', 'save-guard-build'),
                              (root / 'phoeNirvana/evidence/si34-save-integrity/physical-1792-r1', 'review')]:
        for path in sorted(directory.rglob('*')):
            if not path.is_file():
                continue
            require(not path.is_symlink(), 'symlink source is not admitted')
            if path.name == 'media.after.raw':
                omitted.append(pin(path))
                continue
            add(path, prefix + '/' + path.relative_to(directory).as_posix(), 'completed-evidence')
    require(len(omitted) == len(names), 'unexpected omitted NAND count')
    runtime = json.loads((build / 'runtime.json').read_text())
    for ref in runtime['sources']:
        add(ref['path'], 'runtime-source/' + Path(ref['path']).relative_to(root / 'phoeNirvana').as_posix(),
            'exact-runtime-source', ref)
    for name in ['si34_save_guard_physical.py', 'si34_memory_pressure.py', 'si3_memory_layout.py',
                 'verify_si2_runtime_state.py', 'run_si2_ui_step.py', 'run_si3_ui_step.py',
                 'test_si34_save_guard.py', 'si34_cm24_save_guard.py', 'checkpoint.py']:
        add(root / 'phoeNirvana/tools' / name, 'recovery-tools/' + name, 'current-observation-recovery-source')
    add(Path(__file__), 'recovery-tools/si34_physical_guard_preserve.py', 'exact-preparation-source')
    add(prior / 'restore_media_graph.py', 'restore_media_graph.py', 'unchanged-existing-media-restorer')
    for name in ['src/virtual_disk/pnvb_block.h', 'src/compat/cm24_save_guard.md']:
        add(root / 'phoeNirvana' / name, 'runtime-source/' + name, 'current-supporting-header-or-documentation')

    graph = relabel(copy.deepcopy(original_graph))
    graph['archive_dependencies']['graph'] = {k: archive[k] for k in ('bytes', 'sha256', 'library_file_id')}
    parent = graph['states'][-1]
    require(parent['expected']['sha256'] == '9923bf22830b851d9a3907e67b78d61c93a5c04d6d48533e24ef7fef05fcc376',
            'wrong Graph terminal state')
    prior_maps = json.loads((prior / 'SOURCE-MAPS.json').read_text())['maps']
    maps = {('graph' if label == 'current' else label): values for label, values in prior_maps.items()}
    old_rows = {}
    for label, relative in [('c5', 'si34-c5eac75'), ('r3', 'si34-r3-apps-preservation-r1'),
                            ('p1792', 'si34-1792-power-preservation-r1'), ('graph', prior.name)]:
        m = json.loads((root / 'checkpoints' / relative / 'EVIDENCE-MANIFEST.json').read_text())
        source_plan = json.loads((root / 'checkpoints' / relative / 'EVIDENCE-PLAN.json').read_text())
        original_paths = {x['path']: x['source'] for x in source_plan['files']}
        old_rows[label] = (m['files'], original_paths)
    dependencies = json.loads((root / 'pressure-work/save-guard-recovery-plan-r1/EXTERNAL-DEPENDENCIES.json').read_text())
    history = dependencies['history_entry_archive']
    graph['archive_dependencies']['history'] = {k: history[k] for k in ('bytes', 'sha256', 'library_file_id')}
    history_manifest = json.loads((root / 'input-recovery-inventory/selected/phoeNirvana-SI2-history-entry-20261207/manifest.json').read_text())
    old_rows['history'] = (history_manifest['files'], {
        x['path']: str(root / 'input-recovery-inventory/history-entry' / x['path'])
        for x in history_manifest['files']})
    maps['history'] = {}
    graph['compiler_dependency_archive'] = dependencies['compiler_dependency_archive']
    add(root / 'phoeNirvana/evidence/si34-recovery/native-dependencies/DEPENDENCY-RECEIPT.json',
        'preservation/compiler-dependency-receipt.json', 'exact-retained-compiler-dependency-receipt',
        dependencies['compiler_receipt'])

    def reference(ref, label):
        for logical, identity in source_hashes.items():
            if same(ref, identity):
                return dict(bundle='current', path=logical, bytes=ref['bytes'], sha256=ref['sha256'])
        for bundle, (rows, original_paths) in old_rows.items():
            matches = [x for x in rows if same(x, ref)]
            if matches:
                item = matches[0]
                source = Path(original_paths[item['path']])
                require(same(pin(source), ref), 'old source for saved artifact differs')
                maps[bundle][item['path']] = str(source)
                return dict(bundle=bundle, path=item['path'], bytes=ref['bytes'], sha256=ref['sha256'])
        require(ref['bytes'] <= 5000000, 'large dependency must use an existing archive: ' + label)
        return add(ref['path'], 'additional-inputs/' + label + '/' + Path(ref['path']).name,
                   'exact-current-input', ref)

    inputs = []
    for name in names:
        directory = work / name
        result = json.loads((directory / 'result.json').read_text())
        invocation = json.loads((directory / 'invocation.json').read_text())
        require(result['model_segment_accepted'] is True and result['physical_backend_verified'] is True,
                'unaccepted physical segment')
        require(same(pin(directory / 'invocation.json'), result['invocation']), 'invocation changed')
        roles = invocation['input_roles']
        require(same(roles['runtime'], pin(build / 'runtime.json')), 'runtime changed across phases')
        require(same(roles['nand'], parent['expected']), 'physical parent differs')
        media = result['materialized_media']
        require(same(pin(media['child']['path']), media['child']), 'actual final media changed')
        delta = reference(media['delta'], name + '-delta')
        delta['codec'] = 'raw'
        snapshot = reference(result['paired_state']['snapshot'], name + '-snapshot')
        state = dict(name='saveguard1792-' + name, parent=parent['name'], expected=media['child'],
                     delta=delta, snapshot=snapshot, existing_raw_path=media['child']['path'],
                     model_segment_accepted=True, input_snapshot=roles['snapshot'],
                     resume_without_payload=result['resume_without_payload'])
        graph['states'].append(state)
        parent = state
        for role, ref in roles.items():
            if role == 'nand' or ref is None:
                continue
            restore = reference(ref, name + '-' + role)
            if not any(same(ref, row['original']) for row in graph['external_artifact_refs']):
                graph['external_artifact_refs'].append(dict(original=ref, restore=restore))
        inputs.append(dict(phase=name, roles=roles))
    # Preserve the exact capsule and compiled input without duplicating firmware or a toolchain.
    capsule = json.loads(Path(runtime['capsule']['path']).read_text())
    for label, ref in [('stock-os64-raw', runtime['stock_raw']), ('captured-os64-raw', runtime['captured_raw']),
                       ('capsule', runtime['capsule']), ('capsule-image', runtime['capsule_image']),
                       ('resident-elf', capsule['initial_elf'])]:
        restore = reference(ref, label)
        graph['external_artifact_refs'].append(dict(original=ref, restore=restore))
    graph['guard_runtime_input_roles'] = inputs
    graph['guard_scope'] = dict(physical_new_file_create_save_fresh_read_execute=True,
        first_UI_attempt_failed=True, physical_pressure_preservation=False,
        existing_target_overwrite_supported=False, default_enabled=False,
        hardware_execution=False, electrical_power_loss_proven=False)
    save(out / 'MEDIA-GRAPH.json', graph)
    add(out / 'MEDIA-GRAPH.json', 'MEDIA-GRAPH.json', 'exact-restorable-media-graph')
    maps['current'] = sources
    save(out / 'SOURCE-MAPS.json', dict(schema='si34-recorded-local-source-maps/1', maps=maps))
    add(out / 'SOURCE-MAPS.json', 'SOURCE-MAPS.json', 'recorded-local-source-maps')
    save(out / 'OMITTED-RAW.json', dict(schema='si34-omitted-restorable-media/1', files=omitted,
        deleted=False, restore_graph='MEDIA-GRAPH.json', archive_persisted=False))
    add(out / 'OMITTED-RAW.json', 'OMITTED-RAW.json', 'raw-exclusion-receipt-no-deletion')
    add(prior / 'PERSISTENCE-RECEIPT.json', 'preservation/graph-persistence.json', 'saved-base-graph-receipt')
    save(out / 'EVIDENCE-PLAN.json', dict(files=list(plan.values())))
    result = dict(schema='si34-physical-guard-preservation-plan/1', files=len(plan),
        selected_bytes=sum(Path(x['source']).stat().st_size for x in plan.values()),
        omitted_raw_bytes=sum(x['bytes'] for x in omitted), protected_base=graph['protected_base'],
        new_raw_outputs=False, original_files_deleted=False, archive_created=False,
        free_bytes=shutil.disk_usage(root).free)
    save(out / 'PLAN-RECEIPT.json', result)
    print(json.dumps(result))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--workspace', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    prepare(args.workspace.resolve(strict=True), args.output.resolve())


if __name__ == '__main__':
    main()
