#!/usr/bin/env python3
"""Independently re-create the reviewed source transform and bind host tests.

This is admission for a new device-model experiment, not inherited ordinary
acceptance. The old live-model hash whitelist is intentionally untouched.
"""
import argparse
import json
from pathlib import Path
import tempfile
from si34_usb_cable_profile import prepare, pin, SOURCE_TREE, BASE_BUILD

BASE_BINARY = '119a840670c477bd88eb1e5aa727c5396469691745212a8a474b90662810353a'
CHANGED = {'core-usb-pmu-pl022-v2/usb.c', 'core-usb-pmu-pl022-v2/usb.h',
           'headless-usb-pmu-pl022-v2/main.cpp', 'model_profile.h'}
ADDED = {'usb_cable.h', 'usb_cable.inc', 'usb_cable_frontend.inc'}


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def exact(row):
    check(pin(row['path']) == row, 'input pin changed: ' + row['path'])


def validate(build_path, tests_path):
    build_path, tests_path = build_path.resolve(strict=True), tests_path.resolve(strict=True)
    build = json.loads(build_path.read_text()); tests = json.loads(tests_path.read_text())
    directory = build_path.parent
    check(build['schema'] == 'si34-usb-vbus-model-source/1' and build['compiled'] is True,
          'not a completed VBUS model build')
    check(build['command'] == ['make', '-j1', 'TRANSLATION_ENABLED=FALSE', 'SUPPORT_LINUX=TRUE', 'LFLAGS=-pie'],
          'unknown full model command')
    check(build['base_source_tree_sha256'] == SOURCE_TREE and build['base_build']['sha256'] == BASE_BUILD,
          'base source identity differs')
    for row in build['profile_inputs'] + build['changed_files'] + [build['base_build'], build['binary']]:
        exact(row)
    check(Path(build['binary']['path']) == directory / 'headless-usb-pmu-pl022-v2/phoe-harness',
          'binary outside its declared build')
    base = pin(Path(build['source']) / 'headless-usb-pmu-pl022-v2/phoe-harness')
    check(base['sha256'] == BASE_BINARY, 'base ordinary model identity differs')
    source_manifest = json.loads((directory / 'SOURCE.json').read_text())
    expected_source = {k:v for k,v in build.items() if k not in ('command', 'binary')}
    expected_source['compiled'] = False
    check(source_manifest == expected_source, 'build/source manifest mismatch')
    comparisons = []
    with tempfile.TemporaryDirectory(prefix='si34-vbus-source-verify-') as temp:
        reconstructed = Path(temp) / 'prepared'
        remake = prepare(Path(build['source']), reconstructed)
        check([(x['sha256'], x['bytes']) for x in remake['profile_inputs']] ==
              [(x['sha256'], x['bytes']) for x in build['profile_inputs']], 'reviewed transform differs')
        expected_paths = set()
        for path in sorted(reconstructed.rglob('*')):
            if not path.is_file() or path.name == 'SOURCE.json':
                continue
            relative = str(path.relative_to(reconstructed)); expected_paths.add(relative)
            actual = pin(directory / relative); expected = pin(path)
            check((actual['bytes'], actual['sha256']) == (expected['bytes'], expected['sha256']),
                  'compiled tree differs from reproducible transform: ' + relative)
            old = Path(build['source']) / relative
            prior = pin(old) if old.is_file() else None
            change = prior is None or prior['sha256'] != actual['sha256']
            check(change == (relative in CHANGED | ADDED), 'change exceeds reviewed model profile')
            comparisons.append(dict(relative=relative, actual=actual, prior=prior, changed=change))
        actual_sources = {str(p.relative_to(directory)) for p in directory.rglob('*')
            if p.is_file() and (p.suffix in ('.c', '.cpp', '.h', '.inc', '.S') or p.name == 'Makefile')}
        check(actual_sources <= expected_paths, 'extra unreviewed model source')
    check({x['relative'] for x in comparisons if x['changed']} == CHANGED | ADDED,
          'missing reviewed file transformation')
    check(tests['schema'] == 'si34-usb-vbus-host-tests/1' and tests['passed'] and
          tests['full_model_compiled'] and tests['actual_frontend_binary'] == build['binary'] and
          tests['guest_executed'] is False and tests['NAND_opened'] is False, 'host tests do not bind this binary')
    exact(tests['source_manifest']); check(tests['source_manifest'] == pin(directory / 'SOURCE.json'),
          'tests bind a different source tree')
    check(tests['core']['passed'] and tests['core']['cases'] == 87 and
          tests['frontend']['passed'] and tests['frontend']['cases'] == 11 and
          len(tests['actual_frontend_CLI']) == 15, 'required host controls absent')
    cli = tests['actual_frontend_CLI']
    check(all(x['exit'] == 2 and not x['output_files_created'] for x in cli) and
          all(x['rejected_before_snapshot_open'] for x in cli[:-1]) and
          cli[-1]['absent_snapshot_open_expected'], 'actual executable input gate controls failed')
    for row in tests['test_sources'] + tests['binaries'] + [tests['trace']]: exact(row)
    for row in tests['commands']: exact(row['log']); check(row['exit'] == 0, 'host build/run failed')
    return dict(schema='si34-usb-vbus-model-transition/1', build=pin(build_path), tests=pin(tests_path),
        from_model=base, to_model=build['binary'], validator=pin(__file__),
        source_comparison=comparisons, exact_reproduction_of_reviewed_source_transform=True,
        guest_USB_device_semantics_changed=True, NAND_semantics_changed=False,
        guest_CPU_CP15_implementation_changed=False, snapshot_layout_changed=False,
        guest_executed=False, baseline_equivalence_passed=False,
        qualified_for_bounded_model_experiment_preparation=True,
        new_guest_run_acceptance_inherited=False, physical_release_allowed=False)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--build', type=Path, required=True)
    p.add_argument('--tests', type=Path, required=True)
    p.add_argument('--output', type=Path, required=True)
    a = p.parse_args(); result = validate(a.build, a.tests)
    with a.output.open('x') as f: f.write(json.dumps(result, indent=2) + '\n')
    print(json.dumps(dict(report=pin(a.output), to_model=result['to_model'], guest_executed=False)))


if __name__ == '__main__':
    main()
