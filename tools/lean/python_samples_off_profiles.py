"""Explicit composition of the exact legacy samples-off base and five PyLib files.

The legacy profile and its copy-code/oracle contract remain independent inputs.
This module changes no native code and grants no ordinary-runtime qualification.
"""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
if __package__ in (None, ''):
    sys.path.insert(0, str(ROOT/'tools'))
from lean import resource_profiles as legacy
from lean import python_library_profiles as libraries
from lean.runtime_oracles import EXPERIMENTAL_CONTRACT

SCHEMA = 'phoe-resource-profile/5-python-libraries-samples-off'
PROOF_SCHEMA = 'si2-strict-resource-rebuild/3-python-libraries-samples-off'


def pin(path):
    path = Path(path).absolute()
    return dict(path=str(path), **legacy.identity(legacy.regular_bytes(path)))


def composition(base_path):
    base_path = Path(base_path).absolute()
    before = pin(base_path)
    base = legacy.verify(base_path)
    legacy.require(base['schema'] == 'phoe-resource-profile/3-experimental-samples' and
                   base['profile'] == 'Standard' and not base['samples_retained'] and
                   base['contract_sha256'] == EXPERIMENTAL_CONTRACT,
                   'exact legacy samples-off base required')
    raw = libraries.source_payload(libraries.regular_bytes(base['source_file']['path']))
    members = libraries.validated_members(raw)
    files = {row['path']: legacy.regular_bytes(base_path.parent/row['path']) for row in base['files']}
    legacy.require(list(files) == ['phoe-os.tcc2', 'phoe-embed.zip'], 'exact two base files required')
    files.update(libraries.python_library_data(members))
    library_contract = libraries.profile_contract(raw, 'Standard', python_libraries=True)
    record = {k: v for k, v in base.items()
              if k not in ('source_file', 'copy_code_source', 'contract_sha256', 'inventory_sha256')}
    record.update(schema=SCHEMA, base_resource_contract_sha256=base['contract_sha256'],
                  files=base['files']+library_contract['files'][2:],
                  python_libraries=library_contract['python_libraries'])
    measurements = dict(record['measurements'])
    selected = sum(len(body) for body in files.values())
    measurements.update(selected_resource_logical_bytes=selected,
        resource_logical_bytes_saved=measurements['full_resource_logical_bytes']-selected,
        additional_resource_logical_bytes_saved=measurements['standard_resource_logical_bytes']-selected,
        base_resource_logical_bytes=base['measurements']['selected_resource_logical_bytes'],
        added_python_library_bytes=33676,
        bytes_saved_against_retained_python_library_profile=5860814-selected)
    record['measurements'] = measurements
    legacy.require(len(files) == 7 and selected == 3978841 and
                   pin(base_path) == before, 'exact seven-file composition changed')
    manifest = dict(record, base_profile=before, source_file=base['source_file'],
        copy_code_source=base['copy_code_source'], contract_sha256=legacy.digest(legacy.canonical(record)),
        inventory_sha256=base['inventory_sha256'])
    return manifest, files


def build(base_path, output, *, samples_off_python_libraries=False):
    legacy.require(samples_off_python_libraries is True, 'explicit samples-off Python libraries option required')
    manifest, files = composition(base_path)
    output = Path(output).absolute()
    output.mkdir(parents=True, exist_ok=False)
    try:
        for name, body in files.items():
            with (output/name).open('xb') as stream:
                stream.write(body)
        with (output/'INVENTORY.json').open('xb') as stream:
            stream.write(legacy.regular_bytes(Path(base_path).parent/'INVENTORY.json', 8 << 20))
        with (output/'PROFILE.json').open('xb') as stream:
            stream.write(legacy.canonical(manifest))
        verify(output/'PROFILE.json')
    except BaseException:
        for name in (*files, 'INVENTORY.json', 'PROFILE.json'):
            (output/name).unlink(missing_ok=True)
        output.rmdir()
        raise
    return manifest


def verify(manifest_path, source=None):
    path = Path(manifest_path).absolute()
    before = pin(path)
    record = json.loads(legacy.regular_bytes(path, 2 << 20))
    legacy.require(record.get('schema') == SCHEMA, 'explicit samples-off Python libraries schema required')
    base = record['base_profile']
    legacy.require(pin(base['path']) == base, 'samples-off base profile pin changed')
    expected, files = composition(base['path'])
    legacy.require(record == expected, 'combined profile differs from verified base and libraries')
    if source is not None:
        legacy.require(pin(source) == record['source_file'], 'combined profile source identity differs')
    legacy.require(legacy.digest(legacy.regular_bytes(path.parent/'INVENTORY.json', 8 << 20)) ==
                   record['inventory_sha256'], 'combined inventory changed')
    for name, body in files.items():
        legacy.require(legacy.regular_bytes(path.parent/name) == body, 'combined payload changed: '+name)
    legacy.require(pin(path) == before and pin(base['path']) == base, 'combined profile inputs changed')
    return record


def import_specs(manifest_path):
    record = verify(manifest_path)
    return [dict(path=Path(manifest_path).absolute().parent/row['path'],
                 target=row['target'].replace('/', '\\'), offset=0,
                 bytes=row['bytes'], sha256=row['sha256']) for row in record['files']]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('operation', choices=('build', 'verify'))
    parser.add_argument('input', type=Path)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--samples-off-python-libraries', action='store_true')
    args = parser.parse_args()
    if args.operation == 'build':
        if args.output is None:
            parser.error('build requires --output')
        record = build(args.input, args.output, samples_off_python_libraries=args.samples_off_python_libraries)
    else:
        if args.output is not None or args.samples_off_python_libraries:
            parser.error('verify consumes only the explicit manifest')
        record = verify(args.input)
    print(json.dumps(dict(schema=record['schema'], contract_sha256=record['contract_sha256'],
                         measurements=record['measurements'], ordinary_import_qualified=False)))


if __name__ == '__main__':
    main()
