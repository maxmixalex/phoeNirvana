#!/usr/bin/env python3
"""Rebuild the separate Standard relaunch STEP; never starts a guest or copies NAND."""
import argparse
import hashlib
import importlib
import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WORK = ROOT.parent
FROZEN = WORK / 'phoe-return-inventory-cleanup/tools'
SCHEMA = 'si34-standard-return-relaunch-step/1'
NAMES = ('session', 'parent', 'boot', 'previous', 'review', 'ui', 'inventory_plan', 'inventory_result')
FROZEN_HASHES = {
    'si34_standard_return_context.py': '336f0b94880f1771fd54e94444cce491d2c72fb98e81ed56e1c032a3dc8ef21c',
    'si34_standard_outer_audit.py': 'f3d7be05cd7405947cd3cac7dc5dca517019005c509d7bf471fbb6e7f111c958',
    'si34_standard_return_inventory.py': '1f5d880c4373e1e3365c1cb95a988f05aa25196c0a135907df7abd72363bc21e',
    'plan_standard_return_inventory.py': '2ffabc14452e43b2506169f05582e863026f28dedf3a9502814a21ce968d4d11',
    'plan_standard_relaunch.py': 'a97cdf69a7fd021f603a21851b71a4f35b7aa81d928aff66d883f4ce5a4af340',
    'run_standard_return_inventory.py': 'ba47b1b031aea4f02040cde0ccc4dbfee44166c986a7f51dc8e11d8e10fe6354',
}


def check(ok, why):
    if not ok:
        raise ValueError(why)


def pin(path):
    p = Path(path).resolve(strict=True)
    with p.open('rb') as stream:
        sha = hashlib.file_digest(stream, 'sha256').hexdigest()
    return dict(path=str(p), bytes=p.stat().st_size, sha256=sha)


def read(path):
    return json.loads(Path(path).read_text())


def exact_json(left, right):
    # JSON booleans are not interchangeable with 0/1; ordinary dict equality
    # would also accept those substitutions in review and scope fields.
    return json.dumps(left, sort_keys=True, separators=(',', ':'), allow_nan=False) == \
        json.dumps(right, sort_keys=True, separators=(',', ':'), allow_nan=False)


def checked(ref):
    check(type(ref) is dict and set(ref) == {'path', 'bytes', 'sha256'} and
          pin(ref['path']) == ref, 'exact input pin changed')
    return Path(ref['path'])


def sources():
    return [pin(ROOT / 'tools' / name) for name in
            ('validate_standard_relaunch.py', 'run_standard_relaunch.py')]


def frozen_pins():
    result = []
    for name, sha in FROZEN_HASHES.items():
        ref = pin(FROZEN / name)
        check(ref['sha256'] == sha, 'frozen 6a source changed: ' + name)
        result.append(ref)
    return result


def frozen():
    before = frozen_pins()
    for filename in FROZEN_HASHES:
        name = filename[:-3]
        if name in sys.modules:
            check(Path(sys.modules[name].__file__).resolve() == FROZEN / filename,
                  'different already-loaded frozen module: ' + name)
    sys.path.insert(0, str(FROZEN))
    try:
        module = importlib.import_module('plan_standard_relaunch')
        monitor = importlib.import_module('run_standard_return_inventory')
    finally:
        sys.path.remove(str(FROZEN))
    check(frozen_pins() == before, 'frozen sources changed during import')
    return module, monitor


def safe_path(path):
    p = Path(path)
    check(p.is_absolute() and p == p.resolve(strict=False), 'absolute canonical output required')
    check(not any(x.is_symlink() for x in (p, *p.parents)), 'output symlink forbidden')
    return p


def rebind_generated_future(expected, generated, future):
    """Only the three explicit output arguments and their owning directory vary.

    The frozen host-only builder writes a small temporary STEP. Its future is
    intentionally nonexistent even when validating a completed prepare/run.
    No planner/executor or media-copy function is invoked by this operation.
    """
    check(expected['future_run_output'] == str(generated), 'temporary future differs')
    argv = expected['prepare_argv']
    for flag, name in (('--output', 'segment'), ('--nand-child', 'media.child.raw')):
        check(argv.count(flag) == 1 and argv[argv.index(flag) + 1] == str(generated / name),
              'frozen output argument shape differs')
        argv[argv.index(flag) + 1] = str(future / name)
    argv = expected['execute_argv']
    check(len(argv) == 4 and argv[2:] == ['--plan', str(generated / 'segment/PLAN.json')],
          'frozen execute argument shape differs')
    argv[3] = str(future / 'segment/PLAN.json')
    expected['future_run_output'] = str(future)
    return expected


def validate_step(path, require_unused=False):
    path = Path(path).resolve(strict=True)
    before = pin(path)
    value = read(path)
    check(path.name == 'STEP.json' and value.get('schema') == SCHEMA, 'new relaunch STEP schema required')
    check(type(value.get('input_pins')) is dict and set(value['input_pins']) == set(NAMES),
          'complete eight-input binding required')
    inputs = [checked(value['input_pins'][name]) for name in NAMES]
    future = safe_path(value['future_run_output'])
    check(not future.exists() or not require_unused, 'unused future run required')
    check(future != path.parent and future not in path.parents and path.parent not in future.parents,
          'STEP and future run must be disjoint')
    own = sources()
    module, monitor = frozen()
    monitor.safe_host()
    # Reuse the exact frozen host admission, including full actual inventory and
    # old stock-select ancestry. Its only output is this disposable small STEP.
    with tempfile.TemporaryDirectory(prefix='standard-relaunch-check-') as temporary:
        temp = Path(temporary)
        generated = temp / 'unused-future'
        ref = module.prepare(*inputs, temp / 'rebuild', generated)
        expected = rebind_generated_future(read(checked(ref)), generated, future)
        check(not generated.exists(), 'host binder unexpectedly created a future run')
    check(exact_json(value, expected), 'STEP differs from complete frozen host reconstruction')
    check(pin(path) == before and sources() == own, 'STEP or new helper changed during validation')
    check(all(pin(p) == value['input_pins'][name] for name, p in zip(NAMES, inputs)),
          'relaunch input changed after reconstruction')
    frozen_pins()
    return value


def root_review(path, step_path, value):
    before = pin(path)
    parent = read(checked(value['parent']))
    frame = Path(value['parent']['path']).parent / 'final.ppm'
    expected = dict(schema='si34-standard-return-relaunch-root-review/1', reviewer='/root',
                    step=pin(step_path), runner_sources=sources(), parent=value['parent'],
                    snapshot=parent['paired_state']['snapshot'], frame=pin(frame), UI=value['UI'],
                    actual_frame_viewed=True, exact_Launcher_selection_reviewed=True,
                    approve_one_prepare_then_one_UI_segment=True, automatic_next_step=False,
                    new_STEP_schema_explicitly_reviewed=True, physical_execution=False)
    check(exact_json(read(path), expected) and pin(path) == before, 'exact independent root execution review required')
    return before


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--step', type=Path, required=True)
    parser.add_argument('--root-review', type=Path)
    args = parser.parse_args()
    value = validate_step(args.step)
    reviewed = root_review(args.root_review, args.step, value) if args.root_review else None
    print(json.dumps(dict(schema='si34-standard-return-relaunch-validation/1', step=pin(args.step),
                         sources=sources(), root_review=reviewed, validated=True,
                         guest_executed=False, NAND_copied=False)))


if __name__ == '__main__':
    main()
