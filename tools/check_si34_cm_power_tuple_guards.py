#!/usr/bin/env python3
"""Read-only regression checks for the integrated CM power tuple's admission."""
import argparse
import copy
import json
from pathlib import Path
import sys


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ('repo', 'request', 'runtime', 'stock31-raw', 'old-module', 'output'):
        p.add_argument('--' + name, type=Path, required=True)
    a = p.parse_args()
    sys.path[:0] = [str(a.repo / 'host'), str(a.repo / 'tools')]
    from phoeplatform import file_pin, require_offline_build
    from phoeplatform.storage import runtime_binding, CM_POWER_TUPLE
    from build_si34_cm_power_adapter import load_module

    source_names = ('host/phoeplatform/__init__.py', 'host/phoeplatform/catalog.json',
                    'host/phoeplatform/storage.py', 'tools/build_si34_cm_power_adapter.py')
    sources = [file_pin(a.repo / name) for name in source_names]
    inputs = {name: file_pin(getattr(a, name)) for name in ('request', 'runtime', 'old_module')}
    request = json.loads(a.request.read_text())
    runtime = json.loads(a.runtime.read_text())
    platform = require_offline_build(request, {
        'stock31_raw': a.stock31_raw,
        'cm24_raw': runtime['stock_raw']['path'],
        'cm24_captured_raw': runtime['captured_raw']['path'],
    })
    assert platform['qualified_tuple_id'] == CM_POWER_TUPLE
    assert platform['evidence_bytes_verified']
    assert not platform['model_execution_authorized'] and not platform['physical_launch_allowed']
    binding = runtime_binding(platform, runtime)
    assert binding['storage'] == request['storage']
    rows = runtime['native_modules']
    power = [row for row in rows if row['id'] == 'native-cm-power-adapter-v1']
    assert len(power) == 1
    # Establish that the old module is structurally valid, so its rejection below
    # tests evidence binding rather than an unrelated broken input or ELF.
    old, _, _ = load_module(a.old_module)
    assert inputs['old_module']['sha256'] != power[0]['manifest']['sha256']
    cases = []

    def reject(name, value, expected):
        try:
            runtime_binding(platform, value)
        except ValueError as error:
            assert str(error) == expected, (name, str(error))
            cases.append(dict(name=name, rejected=True, reason=str(error)))
        else:
            raise AssertionError(name + ' unexpectedly admitted')

    missing = copy.deepcopy(runtime)
    missing['native_modules'] = [r for r in missing['native_modules'] if r['id'] != power[0]['id']]
    reject('missing_power_row', missing,
           'CM power requires its unique catalog module evidence and runtime module')
    duplicate = copy.deepcopy(runtime)
    duplicate['native_modules'].append(copy.deepcopy(power[0]))
    reject('duplicate_power_row', duplicate,
           'CM power requires its unique catalog module evidence and runtime module')
    earlier = copy.deepcopy(runtime)
    next(r for r in earlier['native_modules'] if r['id'] == power[0]['id'])['manifest'] = inputs['old_module']
    reject('structurally_valid_r1_module_with_r2_component_evidence', earlier,
           'CM power runtime differs from the catalog component evidence')
    assert sources == [file_pin(a.repo / name) for name in source_names]
    assert inputs == {name: file_pin(getattr(a, name)) for name in inputs}
    result = dict(schema='si34-cm-power-tuple-guard-check/1', passed=True,
                  inputs=inputs, admission_sources=sources,
                  actual_firmware_inputs=platform['input_files'],
                  tuple_id=platform['qualified_tuple_id'],
                  evidence=platform['evidence_files'],
                  valid_actual_runtime_admitted=True,
                  old_module_structurally_valid=True, old_used_bytes=old['used_bytes'],
                  negative_cases=cases, inputs_unchanged=True,
                  new_guest_execution=False, physical_execution=False,
                  tool=file_pin(Path(__file__)))
    a.output.parent.mkdir(parents=True, exist_ok=True)
    with a.output.open('x') as f:
        f.write(json.dumps(result, indent=2) + '\n')
    print(json.dumps(dict(passed=True, negative_cases=len(cases), result=file_pin(a.output))))


if __name__ == '__main__':
    main()
