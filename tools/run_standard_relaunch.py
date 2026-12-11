#!/usr/bin/env python3
"""One explicitly reviewed new-schema relaunch; default is host validation only."""
import argparse
import ast
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path
from validate_standard_relaunch import (WORK, check, checked, frozen, frozen_pins, pin, read,
                                       root_review, safe_path, sources, validate_step)

# This bounds each entire host command, including its existing validation and
# finalization. It does not replace/extend the inner 330s model / 360s monitor.
HOST_COMMAND_SECONDS = 600


def inherited_native_group(executor):
    """Verify the actual frozen executor's direct model spawn inherits our group.

    This is a process-group claim, not accounting for arbitrary detached
    descendants. The inner executor still enforces its existing model limits.
    """
    path = checked(executor)
    tree = ast.parse(path.read_text())
    calls = [node for node in ast.walk(tree) if isinstance(node, ast.Call) and
             isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name) and
             node.func.value.id == 'subprocess' and node.func.attr == 'Popen']
    check(len(calls) == 1, 'one frozen native process spawn required')
    call = calls[0]
    check(len(call.args) == 1 and isinstance(call.args[0], ast.Name) and call.args[0].id == 'argv' and
          {kw.arg for kw in call.keywords} == {'env', 'stdout', 'stderr'},
          'native spawn no longer proves inherited process group')
    return dict(executor=executor, Popen_line=call.lineno, new_session=False,
                scope='runner-owned process group; direct native Popen inherits it',
                detached_descendants_accounted=False, existing_inner_model_monitor_unchanged=True)


def write(path, value):
    with path.open('x') as stream:
        stream.write(json.dumps(value, indent=2) + '\n')
        stream.flush()
        os.fsync(stream.fileno())


def command(argv, role, out, monitor):
    started = time.monotonic()
    proc = None
    peak = 0
    forced = None
    try:
        with (out / (role + '.stdout')).open('xb') as stdout, \
                (out / (role + '.stderr')).open('xb') as stderr:
            proc = subprocess.Popen(argv, cwd=WORK / 'phoe-lean', env=monitor.environment(),
                                    stdout=stdout, stderr=stderr, start_new_session=True)
            while True:
                peak = max(peak, monitor.group_rss(proc.pid))
                if peak > 768 * 1024:
                    forced = 'process group RSS bound'
                if shutil.disk_usage(out).free < 1050 * 1024**2:
                    forced = 'remaining disk bound'
                if time.monotonic() - started > HOST_COMMAND_SECONDS:
                    forced = 'outer host command wall bound'
                rc = proc.poll()
                if forced or rc is not None:
                    break
                time.sleep(.2)
            if not forced:
                rc = proc.wait(timeout=3)
    finally:
        if proc is not None:
            monitor.stop_group(proc)
    record = dict(role=role, argv=argv, returncode=rc, forced_stop=forced,
                  wall_seconds=time.monotonic() - started, peak_process_group_RSS_KiB=peak,
                  whole_process_group_cleanup_completed=True,
                  stdout=pin(out / (role + '.stdout')), stderr=pin(out / (role + '.stderr')))
    check(record['wall_seconds'] <= HOST_COMMAND_SECONDS, 'host command exceeded final wall bound')
    return record


def prepared(value, module):
    future = safe_path(value['future_run_output'])
    path = future / 'segment/PLAN.json'
    plan = read(path)
    ctx = module.context(checked(value['session']))
    _, session, loaded = ctx
    loaded['installed_launcher'].validate_plan(plan)
    child = future / 'media.child.raw'
    parent = checked(value['parent_pair']['NAND'])
    actual = pin(child)
    check(plan['source_result'] == value['parent'] and plan['source_plan'] == value['UI'] and
          plan['UI'] == read(checked(value['UI'])) and plan['build'] == session['build'] and
          plan['run_directory'] == str(future / 'segment') and plan['expected_task_child'] == actual and
          plan['inputs']['snapshot'] == value['parent_pair']['snapshot'] and plan['phase'] == 'ui' and
          plan['planner'] == session['planner'] and plan['ordinary_input_validator'] == session['executor'] and
          plan['expected_USB_actions'] == 0 and plan['document_exports'] == [] and plan['readbacks'] == {},
          'prepared ordinary PLAN is not bound to this new STEP')
    check((child.stat().st_dev, child.stat().st_ino) != (parent.stat().st_dev, parent.stat().st_ino) and
          child.stat().st_mode & 0o222 == 0 and not child.is_symlink(), 'independent readonly child required')
    check(all(actual[k] == value['parent_pair']['NAND'][k] for k in ('bytes', 'sha256')) and
          plan['NAND_relocation'] == dict(source=value['parent_pair']['NAND'], target=actual,
          snapshot_unchanged=value['parent_pair']['snapshot'], source_unchanged=True,
          independent_inode=True, host_copy_only=True, guest_state_or_flags_changed=False),
          'exact independent parent copy required')
    module.recheck_context(ctx)
    return pin(path)


def completed(value, plan_pin, module):
    ctx = module.context(checked(value['session']))
    m, session, loaded = ctx
    path = Path(value['future_run_output']) / 'segment/RESULT.json'
    result, plan = m.parent_contract(path, session, loaded)
    check(result['plan'] == plan_pin and result['paired_state'] == dict(
          snapshot=pin(path.parent / 'final.snp'), NAND=pin(path.parent.parent / 'media.child.raw')),
          'final ordinary pair does not belong to this prepared run')
    check(read(checked(result['invocation']))['runner'] == session['executor'], 'different final executor')
    module.recheck_context(ctx)
    return pin(path)


def final_pins(bound, step_path, review_path, value, plan_pin, result_pin):
    """Check immutable identities again after the last potentially long reader."""
    check(pin(step_path) == bound['step'] and sources() == bound['sources'] and
          frozen_pins() == bound['frozen_sources'] and
          root_review(review_path, step_path, value) == bound['review'],
          'final STEP/review/source changed during completed readmission')
    for ref in value['input_pins'].values():
        checked(ref)
    checked(plan_pin)
    checked(result_pin)


def run(step_path, review_path, output):
    step_path = Path(step_path).resolve(strict=True)
    value = validate_step(step_path, require_unused=True)
    review_pin = root_review(review_path, step_path, value)
    module, monitor = frozen()
    monitor.safe_host()
    group_contract = inherited_native_group(read(checked(value['session']))['executor'])
    bound = dict(step=pin(step_path), review=review_pin, sources=sources(), frozen_sources=frozen_pins())
    out = safe_path(Path(output).absolute())
    future = Path(value['future_run_output'])
    check(not out.exists() and out != future and out not in future.parents and future not in out.parents,
          'exclusive separate runner output required')
    # The existing prepare uses strict >1400 MiB; this check happens before any
    # runner output and does not turn its later checks into optional checks.
    check(shutil.disk_usage(out.parent).free > 1400 * 1024**2, 'original prepare space gate')
    out.mkdir()
    report = dict(schema='si34-standard-return-relaunch-run/1', **bound, status='started', commands=[],
                  automatic_retry=False, automatic_next_step=False, legacy_STEP_schema_reused=False,
                  existing_guest_gates_unchanged=True, outer_host_command_seconds=HOST_COMMAND_SECONDS,
                  process_group_contract=group_contract,
                  complete_Home_acceptance_asserted=False, physical_execution=False)
    try:
        write(out / 'EXECUTION.json', report)
        plan_pin = None
        for role in ('prepare_argv', 'execute_argv'):
            check(pin(step_path) == bound['step'] and sources() == bound['sources'] and
                  frozen_pins() == bound['frozen_sources'] and
                  root_review(review_path, step_path, value) == bound['review'], 'run inputs changed')
            check(validate_step(step_path) == value, 'STEP revalidation changed')
            if role == 'execute_argv':
                check(prepared(value, module) == plan_pin, 'prepared PLAN changed before execution')
            row = command(value[role], role, out, monitor)
            report['commands'].append(row)
            check(row['returncode'] == 0 and row['forced_stop'] is None, 'host command did not complete cleanly')
            if role == 'prepare_argv':
                plan_pin = prepared(value, module)
                report['prepared_PLAN'] = plan_pin
        check(validate_step(step_path) == value and root_review(review_path, step_path, value) == bound['review'],
              'STEP/review changed before result acceptance')
        result_pin = completed(value, plan_pin, module)
        final_pins(bound, step_path, review_path, value, plan_pin, result_pin)
        report.update(status='completed', result=result_pin,
                      model_segment_accepted=True, actual_Home_or_document_reopen_qualified=False)
    except BaseException as error:
        report.update(status='failed', error_type=type(error).__name__, error=str(error),
                      model_segment_success_asserted=False)
        raise
    finally:
        report['logs'] = [pin(p) for p in sorted(out.glob('*.std*'))]
        write(out / 'RESULT.json', report)
    return pin(out / 'RESULT.json')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--step', type=Path, required=True)
    parser.add_argument('--root-review', type=Path)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--execute-reviewed-step', action='store_true')
    args = parser.parse_args()
    if args.execute_reviewed_step:
        check(args.root_review is not None and args.output is not None, 'explicit review/output required')
        print(json.dumps(run(args.step, args.root_review, args.output)))
    else:
        value = validate_step(args.step)
        print(json.dumps(dict(validated=pin(args.step), guest_executed=False, NAND_copied=False)))


if __name__ == '__main__':
    main()
