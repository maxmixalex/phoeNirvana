#!/usr/bin/env python3
"""Prepare normal NNSE library repair from verified, observed directory listings.

Never executes a model. Existing files are downloaded and compared, never
overwritten. The explicit v4 source profile contains all five original modules.
"""
import argparse
import json
from pathlib import Path

from lean.python_library_profiles import verify, PYTHON_SCHEMA, PYTHON_LIBRARIES, require
from si34_lifecycle_stock import pin
from si34_compact_pair import verify_pair


def write(path, value):
    with path.open('x') as f:
        json.dump(value, f, indent=2); f.write('\n')


def usb(**operations):
    return dict(label='explicit original Python library installation', seconds=90,
        wall_seconds=180, usb_after_us=500000, stop_after_usb=True, usb_protocol='nnse',
        **operations)


def listing_names(entries):
    names = {}
    for row in entries:
        require(set(row) == {'name','bytes','directory'} and type(row['bytes']) is int and
                row['bytes'] >= 0 and type(row['directory']) is bool, 'exact native listing record required')
        name = row['name']
        require(isinstance(name, str) and name not in ('','.', '..') and
                '/' not in name and '\\' not in name and '\x00' not in name, 'safe direct directory entry required')
        require(name.casefold() not in names, 'case-ambiguous native directory listing')
        names[name.casefold()] = row
    return names


def observed(path, base):
    before = pin(path)
    result = json.loads(path.read_text())
    closure = verify_pair(path, base)
    plan_ref = result['plan']; require(pin(Path(plan_ref['path'])) == plan_ref, 'ordinary plan pin differs')
    plan = json.loads(Path(plan_ref['path']).read_text())
    require(plan['inputs'] == result['inputs'], 'ordinary input closure differs')
    for key in ('physical_execution','snapshot_modified','RAM_or_register_injection'):
        require(plan[key] is False, 'ordinary intervention forbidden')
    action_ref = result['inputs']['actions']; require(pin(Path(action_ref['path'])) == action_ref, 'actions changed')
    actions = json.loads(Path(action_ref['path']).read_text())
    require(plan['actions'] == actions and actions.get('usb_protocol') == 'nnse', 'actual NNSE actions required')
    require(not any(actions.get(k) for k in ('keys','touches','send','mkdir','watch_pc')),
            'only completed read-only USB observations can admit installation')
    require(result['usb_complete'] is True and result['summary']['usb_protocol'] == 'nnse',
            'NNSE operation did not complete')
    rows = result['summary']['usb_actions']
    require(rows and all(x['finished'] is True and type(x['progress']) is int and x['progress'] == 100 for x in rows),
            'complete successful native USB queue required')
    require(pin(path) == before, 'ordinary result changed')
    return result, actions, rows, closure


def prepare(profile_path, output, *, observation=None, base=None, library_listing=None):
    record = verify(profile_path)
    require(record['schema'] == PYTHON_SCHEMA, 'exact new v4 library profile required')
    libraries = {name: pin(profile_path.parent/name) for name in PYTHON_LIBRARIES}
    out = output.absolute(); require(not out.exists(), 'new plan directory required')
    review = dict(schema='si34-ordinary-python-library-install/1', profile=pin(profile_path),
        libraries=libraries, overwritten_existing_files=False, model_executed=False,
        ordinary_import_qualified=False, serializer_OOM_qualified=False)
    if observation is None:
        actions = usb(list=['/']); review.update(stage='list-root', required_parent='observed ordinary endpoint')
    else:
        require(base is not None, 'exact cold base required for actual ordinary paired-state verification')
        result, current_actions, rows, closure = observed(observation, base)
        review.update(execution_parent=pin(observation), paired_closure=closure)
        if library_listing is None:
            require(not current_actions.get('get') and len(rows) == 1 and rows[0]['kind'] == 'dirlist' and
                    current_actions.get('list') == [rows[0]['remote']], 'one actual native directory listing required')
            remote = rows[0]['remote']; names = listing_names(rows[0]['entries'])
            if remote == '/':
                folder = names.get('pylib')
                if folder:
                    require(folder['directory'], 'PyLib name is occupied by a non-directory')
                    actions = usb(list=['/'+folder['name']]); review.update(stage='list-existing-PyLib')
                else:
                    actions = install_actions(libraries, '/PyLib', list(libraries), create=True)
                    review.update(stage='create-absent-PyLib-and-install', existing=[], missing=list(libraries))
            else:
                require(remote.count('/') == 1 and remote[1:].casefold() == 'pylib', 'actual PyLib listing required')
                existing, missing = split_libraries(names)
                review.update(existing=existing, missing=missing, folder=remote)
                if existing:
                    actions = usb(get=[dict(remote=remote+'/'+name, name='existing-'+canonical)
                        for canonical, name in existing.items()])
                    review.update(stage='download-existing-before-comparison', library_listing=pin(observation))
                else:
                    actions = install_actions(libraries, remote, missing)
                    review.update(stage='install-only-proven-absent-files')
        else:
            old, old_actions, old_rows, old_closure = observed(library_listing, base)
            require(result['inputs']['parent'] == pin(library_listing), 'existing-file GET must directly follow the actual listing')
            require(len(old_rows) == 1 and old_rows[0]['kind'] == 'dirlist' and
                    old_actions.get('list') == [old_rows[0]['remote']] and not old_actions.get('get'),
                    'one previous PyLib listing required')
            folder = old_rows[0]['remote']
            require(folder.count('/') == 1 and folder[1:].casefold() == 'pylib', 'previous PyLib folder differs')
            existing, missing = split_libraries(listing_names(old_rows[0]['entries']))
            expected = usb(get=[dict(remote=folder+'/'+name, name='existing-'+canonical)
                for canonical, name in existing.items()])
            require(current_actions == expected and len(rows) == len(existing) and
                    all(x['kind'] == 'get-file' and x['remote'] == item['remote'] for x,item in zip(rows,expected['get'])),
                    'exact existing-file comparison queue required')
            conflicts = []
            compared = []
            for name in existing:
                actual = pin(observation.parent/('existing-'+name)); same = all(actual[k] == libraries[name][k] for k in ('bytes','sha256'))
                compared.append(dict(name=name, actual=actual, original=libraries[name], equal=same))
                if not same: conflicts.append(name)
            review.update(existing=existing, missing=missing, compared=compared, conflicts=conflicts)
            if conflicts:
                actions = None; review.update(stage='conflict-preserved-no-writes')
            elif missing:
                actions = install_actions(libraries, folder, missing); review.update(stage='install-only-proven-absent-files')
            else:
                actions = None; review.update(stage='all-original-library-files-already-present')
    out.mkdir(parents=True)
    if actions is not None:
        require(sum(len(actions.get(k,[])) for k in ('send','get','mkdir','list')) <= 12, 'ordinary queue bound')
        write(out/'ACTIONS.json', actions); review['actions'] = pin(out/'ACTIONS.json')
    write(out/'REVIEW.json', review)
    return review


def split_libraries(names):
    existing, missing = {}, []
    for name in PYTHON_LIBRARIES:
        row = names.get(name.casefold())
        if row is None: missing.append(name)
        else:
            require(not row['directory'], 'library filename is occupied by a directory: '+name)
            existing[name] = row['name']
    return existing, missing


def install_actions(libraries, folder, missing, create=False):
    require(set(missing) <= set(PYTHON_LIBRARIES), 'only original five libraries can be installed')
    operations = dict(send=[dict(local=libraries[n]['path'],remote=folder+'/'+n) for n in missing],
        get=[dict(remote=folder+'/'+n,name='verified-'+n,expected=libraries[n]) for n in PYTHON_LIBRARIES])
    if create: operations['mkdir'] = [folder]
    return usb(**operations)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for key in ('profile','output'): p.add_argument('--'+key, type=Path, required=True)
    for key in ('observation','base','library-listing'): p.add_argument('--'+key, type=Path)
    a = p.parse_args(); r = prepare(a.profile, a.output, observation=a.observation,
        base=a.base, library_listing=a.library_listing)
    print(json.dumps(dict(stage=r['stage'], actions=r.get('actions'), review=pin(a.output/'REVIEW.json'))))


if __name__ == '__main__': main()
