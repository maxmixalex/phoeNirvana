#!/usr/bin/env python3
"""Relocate one exact archived stock-Off diagnostic without changing its inputs.

This is deliberately bound to the saved v2 plan, its qualified original parent,
and its unqualified diagnostic model. It is not a general model admission path.
The historical plan was refused by a disk-space preflight before any guest ran.
All protected inputs must be restored byte-for-byte; only filesystem paths move.
"""
import argparse
import copy
import json
from pathlib import Path

import run_si34_stock_power_reference as stock
from run_si34_usb_power_ui import cpu_layout
from si34_usb_cable_profile import pin
from validate_si34_usb_cable_model import check

PLAN_SHA = 'a7f78926e1f45b42cabbe73d26f1275af5bc96afd5c96fd70a09fd9aad782483'
MODEL_SHA = '2bd8a71fda17c4f0d7330bb4d49b662c57a50a7d0051dee3455e8ae6ab6db19c'
EXECUTOR_SHA = 'b153ec4bc3468507b518765dd396481195522e727602504966984b971361132c'


def relocate(plan_path, bindings_path, output):
    check(pin(plan_path)['sha256'] == PLAN_SHA, 'not the exact archived v2 power plan')
    check(pin(stock.__file__)['sha256'] == EXECUTOR_SHA, 'bounded stock executor changed')
    saved = json.loads(plan_path.read_text())
    check(saved['schema'] == 'si34-stock31-diagnostic-power-plan/1' and
          saved['model']['sha256'] == MODEL_SHA and not saved['whole_system_power_qualified'],
          'archived model or diagnostic scope differs')
    bindings = json.loads(bindings_path.read_text())
    expected = dict(saved['inputs'], model=saved['model'], historical_runner=saved['runner'])
    check(set(bindings) == set(expected), 'bindings must cover every protected input exactly')
    moved, path_map = {}, {}
    for name, reference in expected.items():
        actual = pin(bindings[name])
        check(all(actual[k] == reference[k] for k in ('bytes', 'sha256')),
              'restored bytes differ: ' + name)
        moved[name] = actual
        path_map[reference['path']] = actual['path']
    parent = json.loads(Path(moved['parent_result']['path']).read_text())
    check(parent['model_segment_accepted'] and parent['source_inputs_unchanged'] and
          not parent['physical_hardware'] and not parent['guest_registers_or_PC_changed'],
          'historical parent is not accepted')
    for name, key in (('snapshot', 'snapshot'), ('NAND', 'NAND')):
        check(all(moved[name][k] == parent['paired_state'][key][k] for k in ('bytes', 'sha256')),
              'restored pair differs from accepted parent')
    baseline = json.loads(Path(moved['default_disabled_baseline']['path']).read_text())
    check(baseline['passed'] and baseline['source_inputs_unchanged'] and
          not baseline['guest_inputs'] and not baseline['excluded_guest_or_device_state'],
          'historical default-disabled control did not pass')
    layout = cpu_layout(moved['model']['path'])
    check(layout == saved['CPU_layout'], 'native model CPU ABI changed')
    before = stock.inspect(moved['snapshot'], parent['summary'],
                           Path(moved['stock31']['path']).read_bytes(), layout, True)
    for field in ('actual_CPU', 'CPU_events', 'DDR_SHA256', 'SRAM_SHA256',
                  'SRAM_base', 'source_block_SHA256', 'slots'):
        check(before[field] == saved['before'][field], 'stock parent state differs: ' + field)

    output = output.resolve()
    def path(value):
        if value in path_map:
            return path_map[value]
        if value == saved['output'] or value.startswith(saved['output'] + '/'):
            return str(output) + value[len(saved['output']):]
        check(not value.startswith(('/workspace/', '/tmp/')), 'unbound executable input/output path')
        return value
    p = copy.deepcopy(saved)
    p.update(output=str(output), argv=[path(v) for v in saved['argv']],
             environment={k:path(v) for k,v in saved['environment'].items()},
             inputs={k:moved[k] for k in saved['inputs']}, model=moved['model'],
             runner=pin(__file__), before=before)
    p['inputs'].update(historical_runner=moved['historical_runner'],
                       archived_plan=pin(plan_path), path_bindings=pin(bindings_path))
    p['restoration_replay'] = dict(schema='si34-exact-stock-power-replay/1',
        archived_plan=pin(plan_path), path_bindings=pin(bindings_path),
        executable_arguments_changed_only_by_path_relocation=True,
        original_model_binary_unchanged=True, original_inputs_unchanged=True,
        resumed_failed_child=False, original_preflight_failure_preserved=True,
        new_model_admission=False, whole_system_power_qualified=False)
    return p


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('archived-plan', 'bindings', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--execute', action='store_true')
    a = parser.parse_args()
    p = relocate(a.archived_plan, a.bindings, a.output)
    out = a.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    path = out / 'PLAN.json'
    path.write_text(json.dumps(p, indent=2) + '\n')
    if a.execute:
        stock.execute(p, path)
    else:
        print(json.dumps(dict(plan=pin(path), guest_executed=False)))


if __name__ == '__main__':
    main()
