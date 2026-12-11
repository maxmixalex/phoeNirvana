#!/usr/bin/env python3
"""Extend the saved Graph media ancestry with explicit completed app segments.

Only prepares an exact file selection. Compression, archive verification,
Library persistence and cleanup are separate actions, never implied here.
"""
import argparse
import copy
import json
from pathlib import Path

from si34_physical_guard_preserve import pin, same, save, require


def rebase_current(value, label):
    if isinstance(value, dict):
        return {key: (label if key == 'bundle' and item == 'current' else rebase_current(item, label))
                for key, item in value.items()}
    if isinstance(value, list):
        return [rebase_current(item, label) for item in value]
    return value


def prepare(workspace, specification, output):
    spec_pin = pin(specification)
    spec = json.loads(specification.read_text())
    base = spec.get('prior_checkpoint', dict(directory='si34-graph-inventory-preservation-r1', bundle='graph'))
    require(Path(base['directory']).name == base['directory'] and base['directory'] not in ('.', '..'),
            'invalid prior checkpoint directory')
    label = base['bundle']
    require(label.isidentifier() and label != 'current', 'invalid prior bundle label')
    prior = workspace / 'checkpoints' / base['directory']
    receipt = json.loads((prior / 'PERSISTENCE-RECEIPT.json').read_text())
    archive = next(x for x in receipt['saved_files'] if x['path'].endswith('.tar.xz'))
    require(archive['status'] == 'succeeded' and archive['xattrs_verified'], 'prior graph not persisted')
    manifest = json.loads((prior / 'EVIDENCE-MANIFEST.json').read_text())
    graph_pin = next(x for x in manifest['files'] if x['path'] == 'MEDIA-GRAPH.json')
    require(same(pin(prior / 'MEDIA-GRAPH.json'), graph_pin), 'prior graph changed')
    graph = rebase_current(copy.deepcopy(json.loads((prior / 'MEDIA-GRAPH.json').read_text())), label)
    require(label not in graph['archive_dependencies'], 'prior bundle collides with an ancestor')
    graph['archive_dependencies'][label] = {k: archive[k] for k in ('bytes', 'sha256', 'library_file_id')}
    source_map_pin = next(x for x in manifest['files'] if x['path'] == 'SOURCE-MAPS.json')
    require(same(pin(prior / 'SOURCE-MAPS.json'), source_map_pin), 'prior source map changed')
    maps = {(label if bundle == 'current' else bundle): values for bundle, values in
            json.loads((prior / 'SOURCE-MAPS.json').read_text())['maps'].items()}
    old_rows = {}
    ancestors = [('c5', 'si34-c5eac75'), ('r3', 'si34-r3-apps-preservation-r1'),
                 ('p1792', 'si34-1792-power-preservation-r1'), ('graph', 'si34-graph-inventory-preservation-r1')]
    if label != 'graph':
        ancestors.append((label, prior.name))
    for bundle, directory in ancestors:
        base = workspace / 'checkpoints' / directory
        rows = json.loads((base / 'EVIDENCE-MANIFEST.json').read_text())['files']
        paths = {x['path']: x['source'] for x in json.loads((base / 'EVIDENCE-PLAN.json').read_text())['files']}
        old_rows[bundle] = (rows, paths)
    dependencies = json.loads((workspace / 'pressure-work/save-guard-recovery-plan-r1/EXTERNAL-DEPENDENCIES.json').read_text())
    history = dependencies['history_entry_archive']
    graph['archive_dependencies']['history'] = {k: history[k] for k in ('bytes', 'sha256', 'library_file_id')}
    history_manifest = json.loads((workspace /
        'input-recovery-inventory/selected/phoeNirvana-SI2-history-entry-20261207/manifest.json').read_text())
    old_rows['history'] = (history_manifest['files'], {
        row['path']: str(workspace / 'input-recovery-inventory/history-entry' / row['path'])
        for row in history_manifest['files']})
    # A resumed-only increment may not reference the cold-entry SNP again.
    # Preserve every inherited locator required by older media graph states.
    maps.setdefault('history', {})
    require(not output.exists(), 'output already exists')
    output.mkdir(parents=True)
    selected, hashes, sources, omitted = {}, {}, {}, []

    def add(source, logical, classification, expected=None):
        source = Path(source).resolve(strict=True)
        actual = pin(source)
        require(expected is None or same(actual, expected), 'source identity changed: ' + str(source))
        require(logical not in selected, 'logical path collision: ' + logical)
        selected[logical] = dict(source=str(source), path=logical, classification=classification)
        hashes[logical], sources[logical] = actual, str(source)
        return dict(bundle='current', path=logical, bytes=actual['bytes'], sha256=actual['sha256'])

    def reference(ref, label):
        for logical, identity in hashes.items():
            if same(ref, identity):
                return dict(bundle='current', path=logical, bytes=ref['bytes'], sha256=ref['sha256'])
        for bundle, (rows, paths) in old_rows.items():
            for row in rows:
                if same(ref, row):
                    source = Path(paths[row['path']])
                    require(same(pin(source), ref), 'saved artifact working copy changed: ' + str(source))
                    maps[bundle][row['path']] = str(source)
                    return dict(bundle=bundle, path=row['path'], bytes=ref['bytes'], sha256=ref['sha256'])
        require(ref['bytes'] <= 5_000_000, 'large dependency requires an existing exact archive: ' + label)
        return add(ref['path'], 'additional-inputs/' + label + '/' + Path(ref['path']).name,
                   'exact-current-input', ref)

    def tree(directory, prefix):
        for source in sorted(directory.rglob('*')):
            require(not source.is_symlink(), 'symlinks are not evidence inputs')
            if not source.is_file():
                continue
            if source.name == 'media.after.raw':
                omitted.append(pin(source))
                continue
            add(source, prefix + '/' + source.relative_to(directory).as_posix(), 'completed-evidence')

    states_by_media = {x['expected']['sha256']: x for x in graph['states']}
    new_states = []
    role_records = []
    for row in spec['runs']:
        directory = Path(row['directory']).resolve(strict=True)
        name = row['name']
        require(Path(name).name == name and name not in ('.', '..'), 'invalid phase name')
        tree(directory, 'runs/' + name)
        result = json.loads((directory / 'result.json').read_text())
        invocation = json.loads((directory / 'invocation.json').read_text())
        require(result['model_segment_accepted'] is True and result['physical_backend_verified'] is True,
                'unaccepted physical segment')
        require(same(pin(directory / 'invocation.json'), result['invocation']), 'invocation changed')
        roles = invocation['input_roles']
        parent = states_by_media.get(roles['nand']['sha256'])
        require(parent is not None and same(roles['nand'], parent['expected']), 'unknown physical parent')
        if result['resume_without_payload']:
            require(same(roles['snapshot'], parent['snapshot']), 'resume snapshot belongs to another media endpoint')
        media = result['materialized_media']
        require(same(media['base'], parent['expected']), 'media base differs')
        require(same(pin(media['child']['path']), media['child']), 'actual completed media changed')
        delta = reference(media['delta'], name + '-delta')
        delta['codec'] = 'raw'
        snapshot = reference(result['paired_state']['snapshot'], name + '-snapshot')
        state = dict(name=name, parent=parent['name'], expected=media['child'], delta=delta,
            snapshot=snapshot, existing_raw_path=media['child']['path'], model_segment_accepted=True,
            input_snapshot=roles['snapshot'], resume_without_payload=result['resume_without_payload'])
        graph['states'].append(state)
        states_by_media[media['child']['sha256']] = state
        new_states.append(name)
        role_records.append(dict(phase=name, roles=roles))
        for role, ref in roles.items():
            if role == 'nand' or ref is None:
                continue
            restore = reference(ref, name + '-' + role)
            if not any(same(ref, item['original']) for item in graph['external_artifact_refs']):
                graph['external_artifact_refs'].append(dict(original=ref, restore=restore))
        ui = json.loads((directory / 'ui-plan.json').read_text())
        source_identity = ui['source_plan'] if isinstance(ui['source_plan'], dict) else None
        source_plan = Path(source_identity['path'] if source_identity else ui['source_plan'])
        require(json.loads(source_plan.read_text()) == ui['plan'], 'UI plan changed')
        add(source_plan, 'plans/' + name + '.json', 'exact-UI-plan', source_identity)
    for row in spec.get('extra_trees', []):
        tree(Path(row['directory']).resolve(strict=True), row['prefix'])
    if spec.get('native_inventory_plan'):
        native_plan = Path(spec['native_inventory_plan']).resolve(strict=True)
        native = json.loads(native_plan.read_text())
        native_refs = []

        def inventory_reference(role, ref):
            if role == 'nand':
                target = states_by_media.get(ref['sha256'])
                require(target is not None and same(ref, target['expected']), 'unknown inventory medium')
                restore = dict(media_state=target['name'])
            elif same(ref, graph['native_inventory_original_raw_dependency']['identity']):
                require(same(pin(ref['path']), ref), 'original ARM input changed')
                restore = dict(external_stock31_archive=graph['native_inventory_original_raw_dependency'])
            else:
                restore = reference(ref, 'inventory-' + role)
                if not any(same(ref, item['original']) for item in graph['external_artifact_refs']):
                    graph['external_artifact_refs'].append(dict(original=ref, restore=restore))
            native_refs.append(dict(role=role, original=ref, restore=restore))

        for role, ref in native['input_roles'].items():
            inventory_reference(role, ref)
        build = json.loads(Path(native['input_roles']['build']['path']).read_text())
        for role in ('source', 'elf', 'profile_image'):
            inventory_reference('build-' + role, build[role])
        comparison = json.loads((native_plan.parent / 'AFTER-STOCK-COMPARISON.json').read_text())
        for role in ('post_stock_inventory', 'previous_application_inventory'):
            inventory_reference(role, comparison[role])
        graph['new_native_inventory_inputs'] = native_refs
        graph['new_native_inventory_scope'] = spec['scope']
    for name in ['si34_applications_preserve.py', 'si34_physical_guard_preserve.py',
                 'review_si34_application_runs.py', 'si34_memory_pressure.py', 'si3_memory_layout.py',
                 'verify_si2_runtime_state.py', 'si34_reset_memory.py', 'run_si2_ui_step.py',
                 'run_si3_ui_step.py', 'checkpoint.py']:
        add(workspace / 'phoeNirvana/tools' / name, 'recovery-tools/' + name, 'current-observation-recovery-source')
    prior_rows, prior_paths = old_rows[label]
    restore_pin = next(row for row in prior_rows if row['path'] == 'restore_media_graph.py')
    add(prior_paths['restore_media_graph.py'], 'restore_media_graph.py',
        'unchanged-existing-media-restorer', restore_pin)
    add(specification, 'PRESERVATION-SPECIFICATION.json', 'explicit-selection-specification', spec_pin)
    add(prior / 'PERSISTENCE-RECEIPT.json', 'preservation/' + label + '-persistence.json', 'prior-persistence-receipt')
    graph['new_application_states'] = new_states
    graph['new_application_input_roles'] = role_records
    graph['new_application_scope'] = spec['scope']
    save(output / 'MEDIA-GRAPH.json', graph)
    add(output / 'MEDIA-GRAPH.json', 'MEDIA-GRAPH.json', 'exact-restorable-media-graph')
    maps['current'] = sources
    save(output / 'SOURCE-MAPS.json', dict(schema='si34-recorded-local-source-maps/1', maps=maps))
    add(output / 'SOURCE-MAPS.json', 'SOURCE-MAPS.json', 'recorded-local-source-maps')
    save(output / 'OMITTED-RAW.json', dict(files=omitted, deleted=False, archive_persisted=False))
    add(output / 'OMITTED-RAW.json', 'OMITTED-RAW.json', 'raw-exclusion-no-deletion')
    save(output / 'EVIDENCE-PLAN.json', dict(files=list(selected.values())))
    result = dict(schema='si34-application-preservation-plan/1', files=len(selected),
        selected_bytes=sum(h['bytes'] for h in hashes.values()), new_media_states=len(new_states),
        omitted_raw_bytes=sum(x['bytes'] for x in omitted), archive_created=False, original_files_deleted=False)
    save(output / 'PLAN-RECEIPT.json', result)
    print(json.dumps(result))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--workspace', type=Path, required=True)
    parser.add_argument('--specification', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    prepare(args.workspace.resolve(strict=True), args.specification.resolve(strict=True), args.output.resolve())


if __name__ == '__main__':
    main()
